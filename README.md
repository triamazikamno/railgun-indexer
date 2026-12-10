# railgun-indexer

`railgun-indexer` publishes Railgun artifacts. The current implementation consists of 2 parts:
1. mirrors a POI JSON-RPC node into Postgres, builds POI checkpoint, tail and bridge
artifacts plus current blocked-shields artifacts
2. scans chain RPC(good archive nodes required) for railgun-related events into Postgres, builds binary snapshots  

It pins all artifacts and manifests to IPFS, and updates the POI and chain-indexed IPNS names.

## Prerequisites

- Rust workspace dependencies from the repository root.
- PostgreSQL reachable from the indexer host.
- Filebase S3/IPFS bucket credentials for v1 pinning.
- A 32-byte ed25519 publisher signing key stored on local disk.

## Publisher Key

The key file may contain either 32 raw bytes or hex text for the 32-byte
ed25519 signing seed.

```bash
mkdir -p secrets
openssl rand -hex 32 > secrets/railgun-indexer-publisher.key
chmod 600 secrets/railgun-indexer-publisher.key
```

The same key signs the POI manifest and seeds the POI IPNS identity, which
is derived from it with HKDF, so wallets need only one publisher trust anchor.

## Configuration

Start from the repository-root example:

```bash
cp config.railgun-indexer.example.yaml config.railgun-indexer.yaml
```

Important fields:

- `railgun_indexer.postgres_connection_string`: durable store connection string.
- `railgun_indexer.ipfs_endpoint`: Filebase S3-compatible endpoint, normally `https://s3.filebase.com`.
- `railgun_indexer.publisher_signing_key_path`: key file described above.
- `railgun_indexer.retention_interval`: artifact and manifest cleanup cadence.
- `poi.upstream_url`: POI JSON-RPC endpoint to mirror, for example `https://ppoi.fdi.network`.
- `poi.list_keys`: upstream list operator public keys to mirror.
- `poi.chain_ids`: supported chain IDs: `1`, `56`, `137`, `8453` (Base), `42161`, `11155111` (Sepolia).
- `poi.delta_publish_interval`: the POI publication tick.
- `poi.base_rebuild_interval`: age at which the POI checkpoint rotates.
- `poi.per_pair_concurrency_limit`: maximum concurrent `(list_key, chain_id)` sync workers.
- `chain_indexed.amount_statistics.enabled`: publishes amount statistics after each chain-indexed publication cycle. Defaults to `false`. See Amount Statistics below.
- `chain_indexed.site_lists.providers`: upstream site lists to mirror. Empty by default. See Site Lists below.

See `docs/railgun-indexer-production-validation.md` for the manual production
validation checklist before enabling chain-indexed artifacts as an official
wallet source.

The binary applies a small inline, idempotent Postgres schema setup at startup;
it does not need external migration files beside the deployed executable.

The Filebase publisher uses normal S3 `PutObject` uploads. Filebase returns
the IPFS CID in object metadata, and the indexer copies each object to a stable
CID-based key so later retention sweeps can delete it by CID.

The POI manifest publishes signed artifact descriptors for each scope's
checkpoint catalog, current tail, retained bridges, and blocked-shields
artifact. Each descriptor contains the IPFS
`cid`, SHA-256 as `sha256`, and `byte_size`; wallets must verify those bytes
before parsing artifacts. IPFS/Filebase/gateways are transport only, while the
publisher signature and upstream list-key signatures are the trust boundaries.

Use the root Filebase S3 endpoint, not a bucket-specific host such as
`https://<bucket>.s3.filebase.io`. The bucket is supplied separately with
`RAILGUN_INDEXER_FILEBASE_BUCKET`.

Filebase credentials are read from environment variables:

```bash
export RAILGUN_INDEXER_FILEBASE_ACCESS_KEY=...
export RAILGUN_INDEXER_FILEBASE_SECRET_KEY=...
export RAILGUN_INDEXER_FILEBASE_BUCKET=...
```

## Running

```bash
cargo run --bin railgun-indexer -- --config config.railgun-indexer.yaml
```

The status server binds to `127.0.0.1:8080` by default. Override with
`--status-bind-addr` or `RAILGUN_INDEXER_STATUS_BIND_ADDR`.

```bash
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8080/status
```

## Amount Statistics

With `chain_indexed.amount_statistics.enabled: true`, each chain-indexed
publication cycle also publishes one amount-statistics snapshot per chain and a
manifest that lists them. A chain whose covered block has not moved reuses its
pinned snapshot. When no chain's entry changed, nothing is published until
`ipns_republish_interval` has passed since the active manifest's IPNS
publication. The indexer then publishes a new manifest with the next sequence
and the same entries, which renews the IPNS record.

The chain-indexed publisher key signs the manifest. The manifest goes out under
its own IPNS name, which is derived from that key with HKDF and is different
from the chain-indexed and POI names. A statistics failure never fails
chain-indexed publication.

Wallets need the amount-statistics IPNS name and the chain-indexed
manifest-signing public key. This command prints both without loading config or
starting network services:

```bash
cargo run --bin railgun-indexer -- \
  --print-v4-poi-public-identity \
  --publisher-signing-key-path secrets/railgun-indexer-chain-indexed-publisher.key
```

The command derives every field from the key it is given. With the chain-indexed
publisher key, use `manifest_signing_public_key`,
`amount_statistics_ipns_name` and `site_lists_ipns_name` and ignore the `v4_*`
fields. With the POI publisher key, the reverse holds:
`manifest_signing_public_key` and the `v4_*` fields apply, and the other two
names do not.

`/status` reports statistics publication under `amount_statistics`, which is
`null` while statistics are disabled and until the first cycle runs:

- `manifest_cid` and `sequence`: the active manifest.
- `last_error`: why the last cycle failed, or `null`.
- `chain_failures`: chains whose snapshot this cycle did not publish, each with `chain_id`, `railgun_contract` and `reason`. The manifest keeps such a chain's previous entry, if it has one. A snapshot over 4 MiB compressed or 32 MiB decoded lands here, and so does a chain whose derivation takes longer than 30 s, with a reason that says it timed out.

To recompute a published snapshot from the indexed tables and compare every
figure, take the snapshot CID from the chain's manifest entry and run:

```bash
cargo run --release -p railgun-indexer --bin verify_amount_statistics --locked -- \
  --config config.railgun-indexer.yaml \
  --chain-id 1 \
  --snapshot-cid "$SNAPSHOT_CID"
```

The verifier only reads Postgres and makes no RPC calls. It fetches the snapshot
from the gateways in `trustless_artifacts::DEFAULT_GATEWAYS` (`dweb.link`,
`ipfs.filebase.io`, `ipfs.io`, `gateway.pinata.cloud`) one at a time and checks
the returned bytes against the requested CID, raw or UnixFS, before decoding. A
gateway that serves other content counts as a failed attempt, and the verifier
fails when no gateway returns matching bytes. It prints `every figure matches`
and exits 0, or prints one
`mismatch token=... figure=... published=... recomputed=...` line per difference
and exits with a failure status. It also fails when this database is indexed only
below the snapshot's covered block, or when its indexed header at that block has
a different hash. The indexer records a header only where an indexing range
ended, so another operator's database usually has none at that block. The
verifier then reads the records by block number and prints a note that the
covered block hash was not checked.

## Site Lists

Each entry in `chain_indexed.site_lists.providers` names an upstream file in a
GitHub repository and the adapter that reads it. The example config lists
MetaMask's
[`eth-phishing-detect`](https://github.com/MetaMask/eth-phishing-detect), whose
`src/config.json` is published under the
[DBAD 1.2 licence](https://github.com/MetaMask/eth-phishing-detect/blob/main/LICENSE).
Thanks to MetaMask for maintaining it. With no providers, the indexer publishes
no site-list manifest and contacts no upstream.

After amount statistics, each chain-indexed publication cycle asks GitHub for
the latest commit that changed each provider's file. When it is the commit the
active manifest names, the indexer keeps that entry's pinned snapshot and
downloads nothing. Otherwise it reads the file at that commit, converts it and
pins the snapshot. A snapshot is a format-only copy of the named upstream
commit: the blocked and allowed host lists, sorted and without duplicates, and
nothing else. A provider whose check fails keeps its previous entry; one that
has never succeeded is left out. When no entry changed, nothing is published
until `ipns_republish_interval` has passed, and then the same entries go out
under the next sequence to renew the IPNS record. A site-list failure never
fails the other publications.

The chain-indexed publisher key signs the manifest, which goes out under its
own IPNS name derived from that key. The `--print-v4-poi-public-identity`
command above prints it as `site_lists_ipns_name` when given the chain-indexed
key.

`/status` reports site-list publication under `site_lists`, which is `null`
while no provider is configured and until the first cycle runs:

- `manifest_cid` and `sequence`: the active manifest.
- `last_error`: why the last cycle failed, or `null`.
- `providers`: one object per configured provider that has been checked, with `provider_id`, `published_commit` (the commit the active manifest names), `last_success_unix_seconds`, and `last_failure` with `last_failure_unix_seconds`. A failure stays listed after later successes; compare the two times.

To check every entry of the active manifest against its upstream commit, run:

```bash
cargo run --release -p railgun-indexer --bin verify_site_lists --locked -- \
  --config config.railgun-indexer.yaml
```

The verifier loads the chain-indexed publisher key from the config to derive
the IPNS name and check the manifest signature. It resolves the name and
fetches the manifest and snapshots from the same gateways as
`verify_amount_statistics`, checking each against its CID. For each entry it
checks the snapshot against its descriptor, downloads the upstream file at the
entry's commit, converts it with the configured adapter and compares the
blocked and allowed lists. It prints one `match provider=...` or
`mismatch provider=... reason=...` line per entry. It ends with
`every entry matches` and exits 0, or exits with a failure status naming each
provider that did not match.

## First Run

The first bootstrap can take multiple hours because the public upstream slows
down at deep offsets. The indexer is resumable: after each committed page it
persists `chain_tips`, so a restart continues from the last committed cursor.

During bootstrap, expect:

- Adaptive page sizes to shrink during slow upstream ranges and grow again after successes.
- A POI manifest on the first publication tick, including empty scopes.
- A new POI manifest on later `delta_publish_interval` ticks when events or blocked shields change.

## Common Failures

- Upstream unreachable: page failures and retry/backoff state appear in `/status`; the scraper retries bounded failures and shrinks page size before surfacing a hard error.
- Postgres connection lost: scrape, publication, and retention cycles log failures and retry; restore Postgres and the next cycle resumes from durable state.
- IPFS pinning quota exceeded: publication cycles log the pinning error and retry on the next publication tick; existing published artifacts remain in Postgres for audit.
- Provider data loss or cleared bucket: before reusing a POI artifact CID, the publisher checks that the provider still holds it and repins the bytes if not. A missing active manifest CID triggers a new manifest, and a pending manifest with a missing CID is abandoned and rebuilt at a higher sequence. Superseded CIDs remain in the audit tables and are cleaned up by retention later.
- IPNS DHT publish timeout: manifest pinning may succeed while IPNS update fails; the scheduler retries on the next publication or republish tick.
- Retention sweep behavior: superseded artifact and manifest CIDs older than `retention_interval` are unpinned, but their publication rows are retained for audit.
