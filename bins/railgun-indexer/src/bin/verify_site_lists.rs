use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use clap::Parser;
use eyre::{Context, Result, ensure, eyre};
use railgun_indexer_core::config::{Config, SiteListProviderConfig};
use railgun_indexer_core::manifest::{
    CompressionAlgorithm, PhishingHostsSnapshot, SITE_LIST_MAX_COMPRESSED_BYTES,
    SiteListCompression, SiteListEntry, SiteListSnapshotDescriptor, SiteListsManifestEnvelope,
    content_hash, decode_phishing_hosts_snapshot, load_publisher_signing_key,
};
use railgun_indexer_core::publish::ipns::site_lists_public_identity;
use railgun_indexer_core::site_lists::SiteListUpstreamReader;
use reqwest::Client;
use tracing_subscriber::EnvFilter;
use trustless_artifacts::{DEFAULT_GATEWAYS, TrustlessArtifactFetcher};
use url::Url;

#[derive(Debug, Parser)]
#[command(
    about = "Recompute every snapshot of the active site-lists manifest from its upstream commit and compare the entries"
)]
struct Args {
    #[arg(long, env = "RAILGUN_INDEXER_CONFIG")]
    config: PathBuf,
}

/// A manifest entry with its decoded snapshot when it matches, or why it does not.
type EntryOutcome<'a> = (&'a SiteListEntry, Result<PhishingHostsSnapshot>);

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let config = load_config(&args.config).wrap_err("load config")?;
    // Only the public key and the IPNS name derived from it leave this block.
    let (publisher_key, ipns_name) = {
        let signing_key =
            load_publisher_signing_key(&config.chain_indexed_publisher_signing_key_path)
                .wrap_err("load chain-indexed publisher signing key")?;
        let identity =
            site_lists_public_identity(&signing_key).wrap_err("derive site-lists IPNS identity")?;
        (signing_key.verifying_key().to_bytes(), identity.ipns_name)
    };
    let client = Client::builder()
        .user_agent("railgun-indexer-site-lists-verifier/0.1")
        .build()?;
    let gateways = DEFAULT_GATEWAYS
        .iter()
        .copied()
        .map(Url::parse)
        .collect::<Result<Vec<_>, _>>()
        .wrap_err("parse default IPFS gateways")?;
    let fetcher = TrustlessArtifactFetcher::new(&client, &gateways);
    // Records are checked against the name's key, and the highest sequence comes first.
    let manifest_cid = fetcher
        .resolve_ipns_manifest_candidates(&ipns_name, None)
        .await
        .wrap_err_with(|| format!("resolve {ipns_name}"))?
        .into_iter()
        .next()
        .ok_or_else(|| eyre!("no IPNS record for {ipns_name}"))?
        .cid
        .to_string();
    let envelope = fetcher
        .fetch_manifest_cid(&manifest_cid)
        .await
        .wrap_err_with(|| format!("fetch manifest {manifest_cid}"))?;
    let manifest = SiteListsManifestEnvelope::from_json_slice(&envelope)
        .and_then(|envelope| envelope.verify_trusted(&publisher_key))
        .wrap_err_with(|| format!("verify manifest {manifest_cid}"))?;
    println!(
        "manifest={manifest_cid} sequence={} entries={}",
        manifest.sequence,
        manifest.lists.len()
    );

    let upstream = SiteListUpstreamReader::github().wrap_err("build upstream reader")?;
    let mut outcomes = Vec::with_capacity(manifest.lists.len());
    for entry in &manifest.lists {
        let outcome = async {
            // The fetcher checks the bytes against the CID, so another body cannot be certified.
            let snapshot = fetcher
                .fetch_artifact_cid(&entry.snapshot.cid, SITE_LIST_MAX_COMPRESSED_BYTES)
                .await
                .wrap_err_with(|| format!("fetch snapshot {}", entry.snapshot.cid))?;
            verify_entry(
                &config.chain_indexed.site_lists.providers,
                &upstream,
                entry,
                &snapshot,
            )
            .await
        }
        .await;
        outcomes.push((entry, outcome));
    }
    report(&outcomes)
}

/// Checks the snapshot bytes against the entry's descriptor, then compares the decoded entries
/// with the configured adapter's conversion of the upstream file at the entry's commit.
async fn verify_entry(
    providers: &[SiteListProviderConfig],
    upstream: &SiteListUpstreamReader,
    entry: &SiteListEntry,
    snapshot: &[u8],
) -> Result<PhishingHostsSnapshot> {
    let provider = providers
        .iter()
        .find(|provider| provider.id == entry.id)
        .ok_or_else(|| eyre!("provider is not configured, so its adapter is unknown"))?;
    ensure!(
        provider.adapter.kind() == entry.kind,
        "configured adapter produces kind {}, not {}",
        provider.adapter.kind(),
        entry.kind
    );
    // Publication builds this descriptor for these bytes.
    let expected = SiteListSnapshotDescriptor {
        cid: entry.snapshot.cid.clone(),
        sha256: content_hash(snapshot).into(),
        byte_size: u64::try_from(snapshot.len())?,
        encoding_version: provider.adapter.encoding_version(),
        compression: SiteListCompression::Known(CompressionAlgorithm::Zstd),
    };
    ensure!(
        expected == entry.snapshot,
        "snapshot descriptor does not match the snapshot bytes: published {:?}, expected {expected:?}",
        entry.snapshot
    );
    let published = decode_phishing_hosts_snapshot(snapshot).wrap_err("decode snapshot")?;
    let file = upstream
        .read_file(&entry.upstream)
        .await
        .wrap_err("read upstream file at the entry's commit")?;
    let converted = provider
        .adapter
        .convert(&file)
        .wrap_err("convert upstream file")?;
    let recomputed =
        decode_phishing_hosts_snapshot(&converted.bytes).wrap_err("decode converted snapshot")?;
    let differences = [
        list_difference("blocked", &published.blocked, &recomputed.blocked),
        list_difference("allowed", &published.allowed, &recomputed.allowed),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    ensure!(differences.is_empty(), "{}", differences.join("; "));
    Ok(published)
}

/// How a published list differs from the recomputed one, or `None` when they are equal.
fn list_difference(list: &str, published: &[String], recomputed: &[String]) -> Option<String> {
    if published == recomputed {
        return None;
    }
    let published = published.iter().collect::<BTreeSet<_>>();
    let recomputed = recomputed.iter().collect::<BTreeSet<_>>();
    Some(format!(
        "{list} entries differ: {} only in the snapshot, {} only upstream",
        published.difference(&recomputed).count(),
        recomputed.difference(&published).count()
    ))
}

/// Prints one line per entry and fails, naming each provider that did not match, so the process
/// exits with a failure status.
fn report(outcomes: &[EntryOutcome<'_>]) -> Result<()> {
    let mut failed = Vec::new();
    for (entry, outcome) in outcomes {
        match outcome {
            Ok(snapshot) => println!(
                "match provider={} commit={} blocked={} allowed={}",
                entry.id,
                entry.upstream.commit,
                snapshot.blocked.len(),
                snapshot.allowed.len()
            ),
            Err(error) => {
                println!(
                    "mismatch provider={} commit={} reason={error:#}",
                    entry.id, entry.upstream.commit
                );
                failed.push(entry.id.as_str());
            }
        }
    }
    if failed.is_empty() {
        println!("every entry matches");
        return Ok(());
    }
    Err(eyre!(
        "site lists differ for provider(s) {}",
        failed.join(", ")
    ))
}

fn load_config(path: &PathBuf) -> Result<Config> {
    let data = fs::read_to_string(path).wrap_err("read config file")?;
    serde_yaml::from_str(&data).wrap_err("parse yaml config")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::Router;
    use axum::routing::get;
    use railgun_indexer_core::manifest::{
        PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION, SiteListLicense, SiteListUpstream,
    };
    use railgun_indexer_core::site_lists::SiteListAdapter;

    use super::*;

    const PROVIDER_ID: &str = "metamask-eth-phishing-detect";
    const UPSTREAM_FILE: &[u8] =
        br#"{"blacklist":["b.example","a.example"],"whitelist":["ok.example"],"fuzzylist":[]}"#;

    #[tokio::test]
    async fn snapshot_matching_its_commit_passes_and_a_differing_one_names_the_provider()
    -> Result<()> {
        let upstream = mock_upstream().await?;
        let providers = [provider()];
        let published = SiteListAdapter::EthPhishingDetect
            .convert(UPSTREAM_FILE)?
            .bytes;
        let altered = SiteListAdapter::EthPhishingDetect
            .convert(br#"{"blacklist":["a.example"],"whitelist":["ok.example"]}"#)?
            .bytes;
        let matching = entry(&published);
        // Its descriptor matches its bytes, but they are not the conversion of its commit.
        let differing = entry(&altered);

        let outcomes = vec![
            (
                &matching,
                verify_entry(&providers, &upstream, &matching, &published).await,
            ),
            (
                &differing,
                verify_entry(&providers, &upstream, &differing, &altered).await,
            ),
        ];

        let snapshot = outcomes[0].1.as_ref().map_err(|error| eyre!("{error:#}"))?;
        assert_eq!(snapshot.blocked, ["a.example", "b.example"]);
        let reason = format!(
            "{:#}",
            outcomes[1].1.as_ref().expect_err("differing snapshot")
        );
        assert!(
            reason.contains("blocked entries differ: 0 only in the snapshot, 1 only upstream"),
            "{reason}"
        );
        assert!(report(&outcomes[..1]).is_ok());
        let error = report(&outcomes).expect_err("a mismatch fails the run");
        assert!(error.to_string().contains(PROVIDER_ID), "{error}");
        Ok(())
    }

    /// Serves `UPSTREAM_FILE` at every raw path.
    async fn mock_upstream() -> Result<SiteListUpstreamReader> {
        let app = Router::new().route("/raw/{*path}", get(|| async { UPSTREAM_FILE }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve mock upstream");
        });
        Ok(SiteListUpstreamReader::new(
            &format!("{base}/api"),
            &format!("{base}/raw"),
            Duration::from_secs(5),
        )?)
    }

    fn provider() -> SiteListProviderConfig {
        SiteListProviderConfig {
            id: PROVIDER_ID.to_owned(),
            name: "MetaMask".to_owned(),
            kind: "phishing-hosts".to_owned(),
            adapter: SiteListAdapter::EthPhishingDetect,
            repository: "https://github.com/MetaMask/eth-phishing-detect".to_owned(),
            branch: "main".to_owned(),
            path: "src/config.json".to_owned(),
            license_id: "DBAD-1.2".to_owned(),
            license_url: "https://github.com/MetaMask/eth-phishing-detect/blob/main/LICENSE"
                .to_owned(),
        }
    }

    fn entry(snapshot: &[u8]) -> SiteListEntry {
        SiteListEntry {
            id: PROVIDER_ID.to_owned(),
            name: "MetaMask".to_owned(),
            kind: "phishing-hosts".to_owned(),
            upstream: SiteListUpstream {
                repository: "https://github.com/MetaMask/eth-phishing-detect".to_owned(),
                path: "src/config.json".to_owned(),
                commit: "cccccccccccccccccccccccccccccccccccccccc".to_owned(),
            },
            license: SiteListLicense {
                id: "DBAD-1.2".to_owned(),
                url: "https://github.com/MetaMask/eth-phishing-detect/blob/main/LICENSE".to_owned(),
            },
            snapshot: SiteListSnapshotDescriptor {
                cid: String::new(),
                sha256: content_hash(snapshot).into(),
                byte_size: u64::try_from(snapshot.len()).expect("snapshot size"),
                encoding_version: PHISHING_HOSTS_SNAPSHOT_ENCODING_VERSION,
                compression: SiteListCompression::Known(CompressionAlgorithm::Zstd),
            },
        }
    }
}
