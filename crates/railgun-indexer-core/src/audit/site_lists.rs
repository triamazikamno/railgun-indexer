//! Site-list snapshot and manifest rows, kept like the amount-statistics ones.

use std::time::SystemTime;

use cid::Cid;
use sqlx::{PgPool, Postgres, Transaction};

use super::{Audit, AuditError, i64_to_system_time, i64_to_u64, parse_cid, u64_to_i64};
use crate::manifest::{SiteListEntry, SiteListsManifest, SiteListsManifestEnvelope};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSiteListsManifest {
    pub cid: String,
    pub sequence: u64,
    pub ipns_published_at: SystemTime,
    pub manifest: SiteListsManifest,
}

impl Audit {
    /// The manifest the site-lists IPNS name points at. Its body is read back without
    /// verification: the indexer signed it, and a rotated key must not stop publication.
    pub async fn active_site_lists_manifest(
        pool: &PgPool,
    ) -> Result<Option<ActiveSiteListsManifest>, AuditError> {
        let row = sqlx::query_as::<_, (String, i64, String, i64)>(
            r"
            SELECT cid, ipns_sequence, envelope_json,
                   EXTRACT(EPOCH FROM ipns_published_at)::BIGINT
            FROM published_site_lists_manifests
            WHERE ipns_published_at IS NOT NULL
              AND superseded_at IS NULL
              AND unpinned_at IS NULL
            ORDER BY ipns_sequence DESC, id DESC
            LIMIT 1
            ",
        )
        .fetch_optional(pool)
        .await?;
        let Some((cid, sequence, envelope_json, published_at)) = row else {
            return Ok(None);
        };
        Ok(Some(ActiveSiteListsManifest {
            cid,
            sequence: i64_to_u64(sequence, "ipns_sequence")?,
            ipns_published_at: i64_to_system_time(published_at, "ipns_published_at")?,
            manifest: manifest_body(&envelope_json)?,
        }))
    }

    /// A pinned snapshot of the same provider, upstream commit and bytes as `entry`. Finding the
    /// active entry's snapshot means its commit needs no new download.
    pub async fn live_site_list_snapshot_cid(
        pool: &PgPool,
        entry: &SiteListEntry,
    ) -> Result<Option<Cid>, AuditError> {
        let cid = sqlx::query_scalar::<_, String>(
            r"
            SELECT cid
            FROM published_site_lists_snapshots
            WHERE provider_id = $1
                AND upstream_commit = $2
                AND content_hash = $3
                AND byte_size = $4
                AND encoding_version = $5
                AND unpinned_at IS NULL
            ORDER BY last_referenced_at DESC, published_at DESC
            LIMIT 1
            ",
        )
        .bind(&entry.id)
        .bind(&entry.upstream.commit)
        .bind(entry.snapshot.sha256.as_slice())
        .bind(u64_to_i64(entry.snapshot.byte_size, "byte_size")?)
        .bind(i32::from(entry.snapshot.encoding_version))
        .fetch_optional(pool)
        .await?;

        cid.map(|cid| parse_cid(&cid)).transpose()
    }

    pub async fn record_site_list_snapshot_pin(
        tx: &mut Transaction<'_, Postgres>,
        entry: &SiteListEntry,
        cid: &Cid,
        decoded_byte_size: u64,
    ) -> Result<(), AuditError> {
        sqlx::query(
            r"
            INSERT INTO published_site_lists_snapshots (
                provider_id,
                upstream_commit,
                cid,
                byte_size,
                content_hash,
                decoded_byte_size,
                encoding_version
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (provider_id, upstream_commit, cid)
            DO UPDATE SET
                last_referenced_at = now(),
                unpinned_at = NULL
            ",
        )
        .bind(&entry.id)
        .bind(&entry.upstream.commit)
        .bind(cid.to_string())
        .bind(u64_to_i64(entry.snapshot.byte_size, "byte_size")?)
        .bind(entry.snapshot.sha256.as_slice())
        .bind(u64_to_i64(decoded_byte_size, "decoded_byte_size")?)
        .bind(i32::from(entry.snapshot.encoding_version))
        .execute(&mut **tx)
        .await?;

        Ok(())
    }

    /// Records a pinned manifest as pending IPNS publication. It supersedes a manifest that an
    /// earlier cycle left pending, since this one replaces it.
    pub async fn record_site_lists_manifest_pin(
        tx: &mut Transaction<'_, Postgres>,
        cid: &Cid,
        manifest: &SiteListsManifest,
        envelope_json: &str,
    ) -> Result<(), AuditError> {
        // Providers whose lists are equal share a snapshot CID.
        let mut snapshot_cids = manifest
            .lists
            .iter()
            .map(|entry| entry.snapshot.cid.clone())
            .collect::<Vec<_>>();
        snapshot_cids.sort_unstable();
        snapshot_cids.dedup();
        ensure_live_site_list_snapshots(tx, &snapshot_cids).await?;
        let byte_size =
            i64::try_from(envelope_json.len()).map_err(|_| AuditError::IntegerOutOfRange {
                field: "byte_size",
                value: envelope_json.len().to_string(),
            })?;
        let content_hash = crate::blocked::content_hash(envelope_json.as_bytes());

        sqlx::query(
            r"
            UPDATE published_site_lists_manifests
            SET superseded_at = now()
            WHERE ipns_published_at IS NULL
              AND superseded_at IS NULL
            ",
        )
        .execute(&mut **tx)
        .await?;
        let manifest_id = sqlx::query_scalar::<_, i64>(
            r"
            INSERT INTO published_site_lists_manifests (
                cid,
                ipns_sequence,
                issued_at_ms,
                byte_size,
                content_hash,
                format_version,
                envelope_json
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id
            ",
        )
        .bind(cid.to_string())
        .bind(u64_to_i64(manifest.sequence, "sequence")?)
        .bind(u64_to_i64(manifest.issued_at_ms, "issued_at_ms")?)
        .bind(byte_size)
        .bind(content_hash.as_slice())
        .bind(i32::from(manifest.format_version))
        .bind(envelope_json)
        .fetch_one(&mut **tx)
        .await?;
        reference_site_list_snapshots(tx, manifest_id, &snapshot_cids).await
    }

    /// Marks the manifest as the one IPNS points at, supersedes every other, and makes the commit
    /// each of its entries names the provider's published commit.
    pub async fn record_site_lists_manifest_ipns_publication(
        tx: &mut Transaction<'_, Postgres>,
        cid: &Cid,
        sequence: u64,
    ) -> Result<(), AuditError> {
        let cid = cid.to_string();
        let row = sqlx::query_as::<_, (i64, String)>(
            r"
            UPDATE published_site_lists_manifests
            SET ipns_published_at = COALESCE(ipns_published_at, now())
            WHERE cid = $1
                AND ipns_sequence = $2
                AND superseded_at IS NULL
                AND unpinned_at IS NULL
            RETURNING id, envelope_json
            ",
        )
        .bind(&cid)
        .bind(u64_to_i64(sequence, "sequence")?)
        .fetch_optional(&mut **tx)
        .await?;
        let Some((manifest_id, envelope_json)) = row else {
            return Err(AuditError::UnrecordedManifest { cid });
        };
        sqlx::query(
            r"
            UPDATE published_site_lists_manifests
            SET superseded_at = now()
            WHERE superseded_at IS NULL
              AND id <> $1
            ",
        )
        .bind(manifest_id)
        .execute(&mut **tx)
        .await?;

        let (provider_ids, commits): (Vec<String>, Vec<String>) = manifest_body(&envelope_json)?
            .lists
            .into_iter()
            .map(|entry| (entry.id, entry.upstream.commit))
            .unzip();
        sqlx::query(
            r"
            UPDATE site_lists_provider_state
            SET published_commit = NULL, updated_at = now()
            WHERE published_commit IS NOT NULL
              AND provider_id <> ALL($1::TEXT[])
            ",
        )
        .bind(provider_ids.as_slice())
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            r"
            INSERT INTO site_lists_provider_state (provider_id, published_commit)
            SELECT provider_id, published_commit
            FROM UNNEST($1::TEXT[], $2::TEXT[]) AS entry (provider_id, published_commit)
            ON CONFLICT (provider_id) DO UPDATE SET
                published_commit = EXCLUDED.published_commit,
                updated_at = now()
            ",
        )
        .bind(provider_ids.as_slice())
        .bind(commits.as_slice())
        .execute(&mut **tx)
        .await?;

        Ok(())
    }
}

fn manifest_body(envelope_json: &str) -> Result<SiteListsManifest, AuditError> {
    let envelope: SiteListsManifestEnvelope = serde_json::from_str(envelope_json)?;
    Ok(serde_json::from_str(&envelope.body)?)
}

async fn reference_site_list_snapshots(
    tx: &mut Transaction<'_, Postgres>,
    manifest_id: i64,
    snapshot_cids: &[String],
) -> Result<(), AuditError> {
    sqlx::query(
        r"
        INSERT INTO published_site_lists_manifest_snapshots (manifest_id, snapshot_cid)
        SELECT $1, snapshot_cid
        FROM UNNEST($2::TEXT[]) AS snapshot_cid
        ON CONFLICT (manifest_id, snapshot_cid) DO NOTHING
        ",
    )
    .bind(manifest_id)
    .bind(snapshot_cids)
    .execute(&mut **tx)
    .await?;
    // A snapshot carried forward from an earlier manifest gets no new snapshot pin, so this
    // keeps it retained for the retention interval after its last referencing manifest.
    sqlx::query(
        r"
        UPDATE published_site_lists_snapshots
        SET last_referenced_at = now()
        WHERE cid = ANY($1::TEXT[])
          AND unpinned_at IS NULL
        ",
    )
    .bind(snapshot_cids)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn ensure_live_site_list_snapshots(
    tx: &mut Transaction<'_, Postgres>,
    snapshot_cids: &[String],
) -> Result<(), AuditError> {
    let live_count = sqlx::query_scalar::<_, i64>(
        r"
        SELECT COUNT(DISTINCT cid)
        FROM published_site_lists_snapshots
        WHERE cid = ANY($1::TEXT[])
            AND unpinned_at IS NULL
        ",
    )
    .bind(snapshot_cids)
    .fetch_one(&mut **tx)
    .await?;
    let actual = usize::try_from(live_count).unwrap_or(0);
    if actual != snapshot_cids.len() {
        return Err(AuditError::MissingSiteListSnapshots {
            expected: snapshot_cids.len(),
            actual,
        });
    }
    Ok(())
}
