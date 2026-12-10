#[allow(clippy::wildcard_imports)]
use super::*;

use railgun_indexer_core::config::SiteListProviderConfig;
use railgun_indexer_core::manifest::{
    SITE_LISTS_MANIFEST_FORMAT_VERSION, SiteListCompression, SiteListEntry, SiteListLicense,
    SiteListSnapshotDescriptor, SiteListUpstream, SiteListsManifest, SiteListsManifestEnvelope,
};
use railgun_indexer_core::site_lists::{SiteListUpstreamCheck, SiteListUpstreamReader};

/// Site-list publication, present only when at least one provider is configured.
pub(super) struct SiteListsPublication {
    pub(super) ipns_publisher: IpnsPublisher,
    pub(super) providers: Vec<SiteListProviderConfig>,
    pub(super) upstream: SiteListUpstreamReader,
    pub(super) status: SharedStatus,
}

impl SiteListsPublication {
    pub(super) fn new(
        config: &Config,
        ipns_publisher: IpnsPublisher,
        status: SharedStatus,
    ) -> Result<Self> {
        Ok(Self {
            ipns_publisher,
            providers: config.chain_indexed.site_lists.providers.clone(),
            upstream: SiteListUpstreamReader::github()
                .wrap_err("build site-list upstream reader")?,
            status,
        })
    }
}

impl ChainIndexedPublicationScheduler {
    /// Site lists keep their own sequence, rows and error path: a failure goes to the log and
    /// `/status` and never reaches another publication.
    pub(super) async fn publish_site_lists_cycle(&self, now: SystemTime) {
        let Some(site_lists) = &self.site_lists else {
            return;
        };
        let published = self.publish_site_lists(site_lists, now).await;
        let reported = self.report_site_list_providers(site_lists).await;
        let error = published
            .and(reported)
            .err()
            .map(|error| format_report_chain(&error));
        if let Some(error) = &error {
            warn!(target: LOG_TARGET, error = %error, "site-list publication cycle failed");
        }
        site_lists
            .status
            .write()
            .await
            .record_site_lists_error(error);
    }

    async fn publish_site_lists(
        &self,
        site_lists: &SiteListsPublication,
        now: SystemTime,
    ) -> Result<()> {
        self.ensure_publication_running()?;
        let active = Audit::active_site_lists_manifest(self.store.pool())
            .await
            .wrap_err("load active site-lists manifest")?;
        let previous = active
            .as_ref()
            .map(|active| active.manifest.lists.as_slice())
            .unwrap_or_default();
        let lists = self.refresh_site_lists(site_lists, previous).await;
        if let Some(active) = &active {
            site_lists
                .status
                .write()
                .await
                .record_site_lists_publication(active.cid.clone(), active.sequence);
        }
        // An unchanged commit reuses its pinned snapshot, so its entry matches the active one.
        // Unchanged entries are published again once the active IPNS record is due for renewal.
        let renewal_due = active.as_ref().is_some_and(|active| {
            now.duration_since(active.ipns_published_at)
                .is_ok_and(|elapsed| elapsed >= *self.config.ipns_republish_interval)
        });
        let unchanged = lists == previous && !renewal_due;
        if lists.is_empty() || unchanged {
            return Ok(());
        }

        let issued_at_ms = unix_millis(now)?;
        let manifest = SiteListsManifest {
            format_version: SITE_LISTS_MANIFEST_FORMAT_VERSION,
            issued_at_ms,
            sequence: self
                .store
                .reserve_site_lists_sequence(issued_at_ms)
                .await
                .wrap_err("reserve site-lists sequence")?,
            publisher: PublisherIdentity::ed25519(FixedBytes::ZERO),
            lists,
        };
        let manifest_cid = self.pin_site_lists_manifest(&manifest).await?;
        self.ensure_publication_running()?;
        self.activate_site_lists_manifest(site_lists, &manifest_cid, manifest.sequence)
            .await?;
        info!(target: LOG_TARGET,
            manifest_cid = %manifest_cid,
            sequence = manifest.sequence,
            list_count = manifest.lists.len(),
            "published site-lists manifest"
        );
        Ok(())
    }

    /// Checks each provider in configured order and records the outcome as its last check. A
    /// provider whose check, conversion or pin failed keeps the active manifest's entry.
    async fn refresh_site_lists(
        &self,
        site_lists: &SiteListsPublication,
        previous: &[SiteListEntry],
    ) -> Vec<SiteListEntry> {
        let mut outcomes = Vec::with_capacity(site_lists.providers.len());
        for provider in &site_lists.providers {
            let outcome = self
                .publish_site_list_snapshot(&site_lists.upstream, provider, previous)
                .await
                .map_err(|error| format_report_chain(&error));
            if let Err(reason) = &outcome {
                warn!(target: LOG_TARGET,
                    provider = %provider.id,
                    error = %reason,
                    "site-list snapshot not published; keeping the provider's last entry"
                );
            }
            let failure = outcome.as_ref().err().map(String::as_str);
            if let Err(error) = self
                .store
                .record_site_list_check(&provider.id, failure)
                .await
            {
                warn!(target: LOG_TARGET,
                    provider = %provider.id,
                    error = %error,
                    "failed to record site-list check"
                );
            }
            outcomes.push((provider.id.as_str(), outcome.ok()));
        }
        next_manifest_lists(previous, outcomes)
    }

    /// Reuses the provider's pinned snapshot while the latest commit that changed its file is
    /// the pinned one. Otherwise converts the file at that commit and pins the snapshot, reusing
    /// an identical pinned CID.
    async fn publish_site_list_snapshot(
        &self,
        upstream: &SiteListUpstreamReader,
        provider: &SiteListProviderConfig,
        previous: &[SiteListEntry],
    ) -> Result<SiteListEntry> {
        let pinned = match previous
            .iter()
            .find(|entry| same_upstream_file(entry, provider))
        {
            Some(entry) if self.site_list_snapshot_held(entry).await? => Some(entry),
            _ => None,
        };
        let check = upstream
            .check(provider, pinned.map(|entry| entry.upstream.commit.as_str()))
            .await
            .wrap_err("check site-list upstream")?;
        let (commit, file) = match check {
            SiteListUpstreamCheck::Unchanged { commit } => {
                let pinned =
                    pinned.ok_or_else(|| eyre!("unchanged commit without a pinned snapshot"))?;
                return Ok(site_list_entry(provider, commit, pinned.snapshot.clone()));
            }
            SiteListUpstreamCheck::Changed { commit, file } => (commit, file),
        };
        // Conversion fails for malformed content and for a list over the size limits.
        let encoded = provider
            .adapter
            .convert(&file)
            .wrap_err_with(|| format!("convert upstream file at commit {commit}"))?;
        let snapshot = SiteListSnapshotDescriptor {
            cid: String::new(),
            sha256: FixedBytes::from(content_hash(&encoded.bytes)),
            byte_size: u64::try_from(encoded.bytes.len())
                .wrap_err("site-list snapshot byte size overflow")?,
            encoding_version: provider.adapter.encoding_version(),
            compression: SiteListCompression::Known(CompressionAlgorithm::Zstd),
        };
        let mut entry = site_list_entry(provider, commit, snapshot);
        entry.snapshot.cid = self
            .reuse_or_pin_site_list_snapshot(&entry, encoded.decoded_byte_size, &encoded.bytes)
            .await?;
        Ok(entry)
    }

    /// Whether the audit rows still hold `entry`'s snapshot pinned and the provider still has
    /// it, so its commit needs no new download.
    async fn site_list_snapshot_held(&self, entry: &SiteListEntry) -> Result<bool> {
        let Some(cid) = Audit::live_site_list_snapshot_cid(self.store.pool(), entry)
            .await
            .wrap_err("look up pinned site-list snapshot")?
        else {
            return Ok(false);
        };
        self.ipfs_client
            .contains(&cid)
            .await
            .wrap_err("check pinned site-list snapshot availability")
    }

    async fn reuse_or_pin_site_list_snapshot(
        &self,
        entry: &SiteListEntry,
        decoded_byte_size: u64,
        bytes: &[u8],
    ) -> Result<String> {
        self.ensure_publication_running()?;
        let _pin_lifecycle = self.pin_lifecycle.lock().await;
        let reusable = Audit::live_site_list_snapshot_cid(self.store.pool(), entry)
            .await
            .wrap_err("lookup reusable site-list snapshot CID")?;
        let (cid, ownership) = self
            .reuse_or_pin_bytes(reusable, IndexedArtifactPublicationKind::Chunk, bytes)
            .await?;
        let audit_result = async {
            let mut tx = self
                .store
                .begin()
                .await
                .wrap_err("begin site-list snapshot audit transaction")?;
            Audit::record_site_list_snapshot_pin(&mut tx, entry, &cid, decoded_byte_size)
                .await
                .wrap_err("record site-list snapshot pin")?;
            tx.commit()
                .await
                .wrap_err("commit site-list snapshot audit")
        }
        .await;
        self.settle_pin_audit(&cid, ownership, audit_result, "site-list snapshot")
            .await?;
        self.ensure_publication_running()?;
        Ok(cid.to_string())
    }

    /// Signs the manifest with the chain-indexed publisher key, pins the envelope and records it
    /// as pending.
    async fn pin_site_lists_manifest(&self, manifest: &SiteListsManifest) -> Result<cid::Cid> {
        let envelope_json = site_lists_envelope_json(manifest, &self.signing_key)?;
        let snapshot_cids = manifest
            .lists
            .iter()
            .map(|entry| entry.snapshot.cid.clone())
            .collect::<Vec<_>>();
        let _pin_lifecycle = self.pin_lifecycle.lock().await;
        self.ensure_indexed_artifacts_available(&snapshot_cids)
            .await?;
        let ownership = self.acquire_pin_ownership()?;
        let cid = match pin_manifest(self.ipfs_client.as_ref(), envelope_json.as_bytes()).await {
            Ok(cid) => cid,
            Err(error) => {
                ownership.settle();
                return Err(error).wrap_err("pin site-lists manifest");
            }
        };
        let audit_result = async {
            let mut tx = self
                .store
                .begin()
                .await
                .wrap_err("begin site-lists manifest audit transaction")?;
            Audit::record_site_lists_manifest_pin(&mut tx, &cid, manifest, &envelope_json)
                .await
                .wrap_err("record site-lists manifest pin")?;
            tx.commit()
                .await
                .wrap_err("commit site-lists manifest pin audit")
        }
        .await;
        self.settle_pin_audit(&cid, Some(ownership), audit_result, "site-lists manifest")
            .await?;
        Ok(cid)
    }

    /// Publishes the pinned manifest through the site-lists IPNS name, then records it as
    /// active.
    async fn activate_site_lists_manifest(
        &self,
        site_lists: &SiteListsPublication,
        manifest_cid: &cid::Cid,
        sequence: u64,
    ) -> Result<()> {
        let manifest_cid_string = manifest_cid.to_string();
        site_lists
            .ipns_publisher
            .publish_manifest_cid(&manifest_cid_string, sequence)
            .await
            .wrap_err("publish site-lists manifest CID to IPNS")?;
        self.ensure_publication_running()?;
        let mut tx = self
            .store
            .begin()
            .await
            .wrap_err("begin site-lists manifest IPNS audit transaction")?;
        Audit::record_site_lists_manifest_ipns_publication(&mut tx, manifest_cid, sequence)
            .await
            .wrap_err("record site-lists manifest IPNS publication")?;
        tx.commit()
            .await
            .wrap_err("commit site-lists manifest IPNS audit")?;
        site_lists
            .status
            .write()
            .await
            .record_site_lists_publication(manifest_cid_string, sequence);
        Ok(())
    }

    /// Reports each configured provider's published commit and last checks in `/status`.
    async fn report_site_list_providers(&self, site_lists: &SiteListsPublication) -> Result<()> {
        let providers = self
            .store
            .site_list_provider_states()
            .await
            .wrap_err("load site-list provider states")?
            .into_iter()
            .filter(|state| {
                site_lists
                    .providers
                    .iter()
                    .any(|provider| provider.id == state.provider_id)
            })
            .collect();
        site_lists
            .status
            .write()
            .await
            .record_site_list_providers(providers);
        Ok(())
    }
}

/// The envelope JSON that is pinned for `manifest`, signed with the chain-indexed publisher key.
pub(super) fn site_lists_envelope_json(
    manifest: &SiteListsManifest,
    signing_key: &SigningKey,
) -> Result<String> {
    let envelope = SiteListsManifestEnvelope::sign(manifest, signing_key)
        .wrap_err("sign site-lists manifest")?;
    serde_json::to_string(&envelope).wrap_err("serialize site-lists manifest envelope")
}

/// The next manifest's entries in configured order: each provider's new entry, or the active
/// manifest's entry when this cycle published none for the provider. A provider that was never
/// published and failed is left out.
pub(super) fn next_manifest_lists(
    previous: &[SiteListEntry],
    outcomes: Vec<(&str, Option<SiteListEntry>)>,
) -> Vec<SiteListEntry> {
    outcomes
        .into_iter()
        .filter_map(|(id, entry)| {
            entry.or_else(|| previous.iter().find(|kept| kept.id == id).cloned())
        })
        .collect()
}

/// Whether `entry` names the provider's configured file, so its commit can be compared with
/// upstream's.
fn same_upstream_file(entry: &SiteListEntry, provider: &SiteListProviderConfig) -> bool {
    entry.id == provider.id
        && entry.kind == provider.kind
        && entry.upstream.repository == provider.repository
        && entry.upstream.path == provider.path
}

fn site_list_entry(
    provider: &SiteListProviderConfig,
    commit: String,
    snapshot: SiteListSnapshotDescriptor,
) -> SiteListEntry {
    SiteListEntry {
        id: provider.id.clone(),
        name: provider.name.clone(),
        kind: provider.kind.clone(),
        upstream: SiteListUpstream {
            repository: provider.repository.clone(),
            path: provider.path.clone(),
            commit,
        },
        license: SiteListLicense {
            id: provider.license_id.clone(),
            url: provider.license_url.clone(),
        },
        snapshot,
    }
}
