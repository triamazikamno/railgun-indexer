use super::*;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use railgun_indexer_core::audit::ActiveSiteListsManifest;
use railgun_indexer_core::config::SiteListProviderConfig;
use railgun_indexer_core::manifest::{
    SITE_LISTS_FIXTURE_SIGNING_KEY_SEED, SITE_LISTS_MANIFEST_ENVELOPE_FIXTURE, SiteListCompression,
    SiteListEntry, SiteListLicense, SiteListSnapshotDescriptor, SiteListUpstream,
    SiteListsManifest, SiteListsManifestEnvelope, decode_phishing_hosts_snapshot,
};
use railgun_indexer_core::site_lists::{SiteListAdapter, SiteListUpstreamReader};

pub(super) const COMMIT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const COMMIT_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PROVIDER_ID: &str = "metamask-eth-phishing-detect";
const UPSTREAM_FILE: &str = r#"{"blacklist":["phish.example"],"whitelist":["ok.example"]}"#;

#[test]
fn indexer_signing_reproduces_the_shared_envelope_fixture() -> Result<()> {
    let fixture = SiteListsManifestEnvelope::from_json_slice(
        SITE_LISTS_MANIFEST_ENVELOPE_FIXTURE.as_bytes(),
    )?;
    let manifest: SiteListsManifest = serde_json::from_str(&fixture.body)?;
    let signing_key = SigningKey::from_bytes(&SITE_LISTS_FIXTURE_SIGNING_KEY_SEED);

    let signed = site_lists_envelope_json(&manifest, &signing_key)?;

    // The fixture file is pretty-printed, so compare the parsed envelope: the body string, the
    // publisher and the signature.
    let signed = SiteListsManifestEnvelope::from_json_slice(signed.as_bytes())?;
    assert_eq!(signed, fixture);
    signed.verify_trusted(&signing_key.verifying_key().to_bytes())?;
    Ok(())
}

#[test]
fn failing_provider_keeps_its_previous_entry_beside_a_changed_one() {
    let kept = list_entry("failing", COMMIT_A);
    let changed = list_entry("changed", COMMIT_B);

    let lists = next_manifest_lists(
        &[kept.clone(), list_entry("changed", COMMIT_A)],
        vec![
            ("failing", None),
            ("changed", Some(changed.clone())),
            ("never-published", None),
        ],
    );

    assert_eq!(lists, vec![kept, changed]);
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL"]
async fn unchanged_site_list_publishes_nothing_before_renewal_and_a_renewal_after() -> Result<()> {
    let (_postgres, store) = reconciliation_store().await?;
    let ipfs = Arc::new(ReconciliationIpfs::default());
    let mut scheduler = reconciliation_scheduler(
        store.clone(),
        ipfs.clone(),
        SigningKey::from_bytes(&[87; 32]),
    )?;
    let upstream = MockUpstream::at(COMMIT_A);
    let status = enable_site_lists(&mut scheduler, &spawn_upstream(upstream.clone()).await?)?;

    // The site-lists IPNS task does not run, so the step fails after pinning its manifest.
    scheduler
        .publish_cycles(UNIX_EPOCH + Duration::from_secs(STATISTICS_BLOCK_TIMESTAMP))
        .await
        .wrap_err("a site-list failure must not fail chain-indexed publication")?;
    let error = status
        .read()
        .await
        .site_lists
        .clone()
        .and_then(|site_lists| site_lists.last_error)
        .unwrap_or_default();
    assert!(
        error.contains("publish site-lists manifest CID to IPNS"),
        "{error}"
    );
    let first = activate_pending_site_lists_manifest(&store).await?;
    // Checked as a wallet would: the envelope against the chain-indexed key, then the entry
    // against the pinned snapshot.
    let pinned = ipfs.pinned_bytes();
    let manifest = SiteListsManifestEnvelope::from_json_slice(pinned_at(&pinned, &first.cid))?
        .verify_trusted(&scheduler.signing_key.verifying_key().to_bytes())?;
    let [entry] = manifest.lists.as_slice() else {
        panic!("one entry expected: {:?}", manifest.lists);
    };
    assert_eq!(
        (entry.id.as_str(), entry.upstream.commit.as_str()),
        (PROVIDER_ID, COMMIT_A)
    );
    let snapshot = pinned_at(&pinned, &entry.snapshot.cid);
    assert_eq!(
        entry.snapshot.sha256,
        FixedBytes::from(content_hash(snapshot))
    );
    assert_eq!(entry.snapshot.byte_size, u64::try_from(snapshot.len())?);
    assert_eq!(
        decode_phishing_hosts_snapshot(snapshot)?.blocked,
        ["phish.example"]
    );
    let pins_after_first_cycle = ipfs.pin_count();

    scheduler
        .publish_cycles(first.ipns_published_at + Duration::from_mins(10))
        .await?;

    assert_eq!(ipfs.pin_count(), pins_after_first_cycle);
    assert_eq!(
        upstream.raw_requests(),
        1,
        "an unchanged commit is not read"
    );
    let manifests: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM published_site_lists_manifests")
        .fetch_one(store.pool())
        .await?;
    assert_eq!(manifests, 1);

    scheduler
        .publish_cycles(first.ipns_published_at + *scheduler.config.ipns_republish_interval)
        .await?;

    assert_eq!(
        ipfs.pin_count(),
        pins_after_first_cycle + 1,
        "a renewal pins its manifest and no snapshot"
    );
    assert_eq!(upstream.raw_requests(), 1);
    let renewal = activate_pending_site_lists_manifest(&store).await?;
    assert!(renewal.sequence > first.sequence);
    assert_eq!(renewal.manifest.lists, first.manifest.lists);
    Ok(())
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL"]
async fn failing_checks_after_a_success_keep_the_published_commit_in_status() -> Result<()> {
    let (_postgres, store) = reconciliation_store().await?;
    let mut scheduler = reconciliation_scheduler(
        store.clone(),
        Arc::new(ReconciliationIpfs::default()),
        SigningKey::from_bytes(&[89; 32]),
    )?;
    let upstream = MockUpstream::at(COMMIT_A);
    let status = enable_site_lists(&mut scheduler, &spawn_upstream(upstream.clone()).await?)?;
    scheduler
        .publish_cycles(UNIX_EPOCH + Duration::from_secs(STATISTICS_BLOCK_TIMESTAMP))
        .await?;
    let first = activate_pending_site_lists_manifest(&store).await?;

    upstream.fail();
    scheduler
        .publish_cycles(first.ipns_published_at + Duration::from_mins(10))
        .await?;

    let site_lists = status
        .read()
        .await
        .site_lists
        .clone()
        .expect("site-list status");
    assert_eq!(site_lists.manifest_cid, Some(first.cid));
    assert_eq!(site_lists.sequence, Some(first.sequence));
    let [provider] = site_lists.providers.as_slice() else {
        panic!("one provider expected: {:?}", site_lists.providers);
    };
    assert_eq!(provider.provider_id, PROVIDER_ID);
    assert_eq!(provider.published_commit.as_deref(), Some(COMMIT_A));
    assert!(provider.last_success_unix_seconds.is_some());
    let failure = provider.last_failure.as_deref().unwrap_or_default();
    assert!(failure.contains("503"), "{failure}");
    assert!(provider.last_failure_unix_seconds.is_some());
    Ok(())
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL"]
async fn other_manifest_bytes_are_identical_with_site_lists_enabled_and_disabled() -> Result<()> {
    let disabled = published_manifests_json(true, false).await?;
    let enabled = published_manifests_json(true, true).await?;

    assert!(
        disabled.1.is_some(),
        "the amount-statistics manifest is compared"
    );
    assert_eq!(enabled, disabled);
    Ok(())
}

/// The pinned bytes whose raw block CID is `cid`, so finding them checks the CID.
fn pinned_at<'a>(pinned: &'a [Vec<u8>], cid: &str) -> &'a [u8] {
    pinned
        .iter()
        .find(|bytes| raw_block_cid(bytes).is_ok_and(|pinned_cid| pinned_cid.to_string() == cid))
        .unwrap_or_else(|| panic!("nothing pinned under {cid}"))
}

/// Enables site lists with the `MetaMask` provider read from the mock upstream at
/// `upstream_base`, and returns the status they report to. The IPNS task is dropped, so every
/// site-lists IPNS publication fails at once.
pub(super) fn enable_site_lists(
    scheduler: &mut ChainIndexedPublicationScheduler,
    upstream_base: &str,
) -> Result<SharedStatus> {
    let (ipns_publisher, _ipns_task) = IpnsPublisher::new_site_lists(
        &scheduler.signing_key,
        IpnsPublisherConfig {
            bootstrap_peers: Vec::new(),
            record_lifetime: Duration::from_mins(1),
            record_ttl: Duration::from_secs(30),
            publish_timeout: Duration::from_secs(1),
        },
    )?;
    let status = Status::default().shared();
    scheduler.site_lists = Some(SiteListsPublication {
        ipns_publisher,
        providers: vec![metamask_provider()],
        upstream: SiteListUpstreamReader::new(
            &format!("{upstream_base}/api"),
            &format!("{upstream_base}/raw"),
            Duration::from_secs(5),
        )?,
        status: status.clone(),
    });
    Ok(status)
}

/// Answers GitHub's commit query with one commit, or with status 503 once `fail` is called, and
/// serves `UPSTREAM_FILE` at any raw path.
pub(super) struct MockUpstream {
    commit: Mutex<Option<&'static str>>,
    raw_requests: AtomicUsize,
}

impl MockUpstream {
    pub(super) fn at(commit: &'static str) -> Arc<Self> {
        Arc::new(Self {
            commit: Mutex::new(Some(commit)),
            raw_requests: AtomicUsize::new(0),
        })
    }

    fn fail(&self) {
        *self.commit.lock().expect("commit lock") = None;
    }

    fn raw_requests(&self) -> usize {
        self.raw_requests.load(Ordering::SeqCst)
    }
}

/// Serves `upstream` with the API under `/api` and raw files under `/raw`, and returns its base
/// URL.
pub(super) async fn spawn_upstream(upstream: Arc<MockUpstream>) -> Result<String> {
    let app = Router::new()
        .route("/api/repos/{owner}/{repo}/commits", get(commits))
        .route("/raw/{*path}", get(raw_file))
        .with_state(upstream);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve mock upstream");
    });
    Ok(base)
}

async fn commits(State(upstream): State<Arc<MockUpstream>>) -> (StatusCode, String) {
    match *upstream.commit.lock().expect("commit lock") {
        Some(commit) => (StatusCode::OK, format!(r#"[{{"sha":"{commit}"}}]"#)),
        None => (StatusCode::SERVICE_UNAVAILABLE, String::new()),
    }
}

async fn raw_file(State(upstream): State<Arc<MockUpstream>>) -> &'static str {
    upstream.raw_requests.fetch_add(1, Ordering::SeqCst);
    UPSTREAM_FILE
}

/// Records the pending site-lists manifest as published to IPNS, as a running IPNS task would,
/// and returns it as the active manifest.
async fn activate_pending_site_lists_manifest(store: &Store) -> Result<ActiveSiteListsManifest> {
    let (cid, sequence): (String, i64) = sqlx::query_as(
        r"
        SELECT cid, ipns_sequence
        FROM published_site_lists_manifests
        WHERE ipns_published_at IS NULL AND superseded_at IS NULL
        ",
    )
    .fetch_one(store.pool())
    .await?;
    let mut tx = store.begin().await?;
    Audit::record_site_lists_manifest_ipns_publication(
        &mut tx,
        &cid.parse::<Cid>()?,
        u64::try_from(sequence)?,
    )
    .await?;
    tx.commit().await?;
    Audit::active_site_lists_manifest(store.pool())
        .await?
        .ok_or_else(|| eyre!("no active site-lists manifest"))
}

fn metamask_provider() -> SiteListProviderConfig {
    SiteListProviderConfig {
        id: PROVIDER_ID.to_owned(),
        name: "MetaMask".to_owned(),
        kind: "phishing-hosts".to_owned(),
        adapter: SiteListAdapter::EthPhishingDetect,
        repository: "https://github.com/MetaMask/eth-phishing-detect".to_owned(),
        branch: "main".to_owned(),
        path: "src/config.json".to_owned(),
        license_id: "DBAD-1.2".to_owned(),
        license_url: "https://github.com/MetaMask/eth-phishing-detect/blob/main/LICENSE".to_owned(),
    }
}

fn list_entry(id: &str, commit: &str) -> SiteListEntry {
    SiteListEntry {
        id: id.to_owned(),
        name: id.to_owned(),
        kind: "phishing-hosts".to_owned(),
        upstream: SiteListUpstream {
            repository: format!("https://github.com/example/{id}"),
            path: "hosts.json".to_owned(),
            commit: commit.to_owned(),
        },
        license: SiteListLicense {
            id: "CC0-1.0".to_owned(),
            url: format!("https://github.com/example/{id}/blob/main/LICENSE"),
        },
        snapshot: SiteListSnapshotDescriptor {
            cid: format!("bafy{id}{commit}"),
            sha256: FixedBytes::ZERO,
            byte_size: 1,
            encoding_version: 1,
            compression: SiteListCompression::Known(CompressionAlgorithm::Zstd),
        },
    }
}
