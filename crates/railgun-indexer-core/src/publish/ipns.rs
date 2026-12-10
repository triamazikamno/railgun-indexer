use crate::audit::ChainCanonicalityLease;
use crate::config::Config;
use async_trait::async_trait;
use cid::Cid;
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use libp2p::core::transport::Boxed;
use libp2p::core::{muxing::StreamMuxerBox, upgrade};
use libp2p::futures::StreamExt;
use libp2p::kad::store::MemoryStore;
use libp2p::kad::{self, GetRecordOk, Quorum, Record, RecordKey};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{DialError, SwarmEvent};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, Transport as _, connection_limits, dns, identity,
    noise, tcp, yamux,
};
use multibase::Base;
use rust_ipns::Record as IpnsRecord;
use sha2::Sha256;
use std::collections::VecDeque;
use std::str;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};
use zeroize::{Zeroize, Zeroizing};

/// Salt of every HKDF-derived IPNS identity; the info string separates the domains.
pub const V4_POI_IPNS_KDF_SALT: &[u8] = b"railgun-indexer/ipns-key-derivation/v1";
pub const V4_POI_IPNS_KDF_INFO: &[u8] = b"poi-artifact/chunked-manifest/v4";
pub const AMOUNT_STATISTICS_IPNS_KDF_INFO: &[u8] = b"amount-statistics/snapshot-manifest/v1";
pub const SITE_LISTS_IPNS_KDF_INFO: &[u8] = b"site-lists/snapshot-manifest/v1";

const IPNS_RECORD_KEY_PREFIX: &[u8] = b"/ipns/";
const IPFS_PATH_PREFIX: &str = "/ipfs/";
const LIBP2P_KEY_CODEC: u64 = 0x72;
const IPFS_KAD_PROTOCOL: &str = "/ipfs/kad/1.0.0";
const IPNS_PUBLISH_QUEUE_CAPACITY: usize = 16;
const IPNS_REBOOTSTRAP_INTERVAL: Duration = Duration::from_mins(5);
const IPNS_MAX_ESTABLISHED_CONNECTIONS: u32 = 32;
const IPNS_MIN_CONNECTED_PEERS_FOR_PUBLISH: usize = 8;
const IPNS_PUBLISH_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(10),
];
const IPNS_MIN_RETRY_REMAINING: Duration = Duration::from_secs(1);

pub const DEFAULT_IPNS_BOOTSTRAP_PEERS: &[&str] = &[
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt",
];

type KadSwarm = Swarm<IpnsBehaviour>;
type IpnsTransport = Boxed<(PeerId, StreamMuxerBox)>;

#[derive(libp2p::swarm::NetworkBehaviour)]
#[behaviour(prelude = "libp2p::swarm::derive_prelude")]
struct IpnsBehaviour {
    kad: kad::Behaviour<MemoryStore>,
    limits: connection_limits::Behaviour,
}

#[derive(Debug, Clone)]
pub struct IpnsPublisherConfig {
    pub bootstrap_peers: Vec<Multiaddr>,
    pub record_lifetime: Duration,
    pub record_ttl: Duration,
    pub publish_timeout: Duration,
}

impl IpnsPublisherConfig {
    pub fn from_indexer_config(config: &Config) -> Result<Self, IpnsError> {
        let bootstrap_peers = config
            .ipns_bootstrap_peers
            .iter()
            .map(|addr| {
                addr.parse::<Multiaddr>()
                    .map_err(|source| IpnsError::InvalidBootstrapAddress {
                        addr: addr.clone(),
                        source,
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            bootstrap_peers,
            record_lifetime: *config.ipns_record_lifetime,
            record_ttl: *config.ipns_record_ttl,
            publish_timeout: *config.ipns_publish_timeout,
        })
    }
}

#[derive(Debug, Clone)]
pub struct IpnsPublisher {
    peer_id: PeerId,
    ipns_name: String,
    publish_timeout: Duration,
    requests: mpsc::Sender<PublishRequest>,
}

#[derive(Debug)]
pub struct IpnsPublisherTask {
    keypair: identity::Keypair,
    peer_id: PeerId,
    config: IpnsPublisherConfig,
    requests: mpsc::Receiver<PublishRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedPublicIdentity {
    pub ed25519_public_key: [u8; 32],
    pub peer_id: PeerId,
    pub ipns_name: String,
}

// async_trait marks the boxed futures `#[must_use]`.
#[async_trait]
#[allow(clippy::double_must_use)]
pub trait ManifestIpnsPublisher: Send + Sync {
    async fn publish_manifest_cid(
        &self,
        manifest_cid: &str,
        sequence: u64,
    ) -> Result<IpnsPublication, IpnsError>;
}

#[async_trait]
impl ManifestIpnsPublisher for IpnsPublisher {
    async fn publish_manifest_cid(
        &self,
        manifest_cid: &str,
        sequence: u64,
    ) -> Result<IpnsPublication, IpnsError> {
        self.publish_manifest_cid(manifest_cid, sequence).await
    }
}

#[derive(Debug)]
struct PublishRequest {
    manifest_cid: String,
    sequence: u64,
    timeout: Duration,
    deadline: time::Instant,
    not_before: time::Instant,
    attempts_started: u32,
    response: oneshot::Sender<Result<IpnsPublication, IpnsError>>,
    canonicality_lease: Option<ChainCanonicalityLease>,
}

impl IpnsPublisher {
    pub fn new(
        signing_key: &SigningKey,
        config: IpnsPublisherConfig,
    ) -> Result<(Self, IpnsPublisherTask), IpnsError> {
        let keypair = identity_keypair_from_signing_key(signing_key)?;
        Self::from_identity_keypair(keypair, config)
    }

    pub fn new_v4_poi(
        poi_publisher_signing_key: &SigningKey,
        config: IpnsPublisherConfig,
    ) -> Result<(Self, IpnsPublisherTask), IpnsError> {
        let keypair = derived_identity_keypair(poi_publisher_signing_key, V4_POI_IPNS_KDF_INFO)?;
        Self::from_identity_keypair(keypair, config)
    }

    pub fn new_amount_statistics(
        chain_indexed_publisher_signing_key: &SigningKey,
        config: IpnsPublisherConfig,
    ) -> Result<(Self, IpnsPublisherTask), IpnsError> {
        let keypair = derived_identity_keypair(
            chain_indexed_publisher_signing_key,
            AMOUNT_STATISTICS_IPNS_KDF_INFO,
        )?;
        Self::from_identity_keypair(keypair, config)
    }

    pub fn new_site_lists(
        chain_indexed_publisher_signing_key: &SigningKey,
        config: IpnsPublisherConfig,
    ) -> Result<(Self, IpnsPublisherTask), IpnsError> {
        let keypair = derived_identity_keypair(
            chain_indexed_publisher_signing_key,
            SITE_LISTS_IPNS_KDF_INFO,
        )?;
        Self::from_identity_keypair(keypair, config)
    }

    fn from_identity_keypair(
        keypair: identity::Keypair,
        config: IpnsPublisherConfig,
    ) -> Result<(Self, IpnsPublisherTask), IpnsError> {
        let peer_id = PeerId::from(keypair.public());
        let ipns_name = ipns_name(peer_id)?;
        let (request_tx, request_rx) = mpsc::channel(IPNS_PUBLISH_QUEUE_CAPACITY);
        let publisher = Self {
            peer_id,
            ipns_name,
            publish_timeout: config.publish_timeout,
            requests: request_tx,
        };
        let task = IpnsPublisherTask {
            keypair,
            peer_id,
            config,
            requests: request_rx,
        };
        Ok((publisher, task))
    }

    #[must_use]
    pub const fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn ipns_name(&self) -> Result<String, IpnsError> {
        Ok(self.ipns_name.clone())
    }

    pub async fn publish_manifest_cid(
        &self,
        manifest_cid: &str,
        sequence: u64,
    ) -> Result<IpnsPublication, IpnsError> {
        self.publish_manifest_cid_inner(manifest_cid, sequence, None)
            .await
    }

    pub async fn publish_manifest_cid_with_lease(
        &self,
        manifest_cid: &str,
        sequence: u64,
        canonicality_lease: ChainCanonicalityLease,
    ) -> Result<IpnsPublication, IpnsError> {
        self.publish_manifest_cid_inner(manifest_cid, sequence, Some(canonicality_lease))
            .await
    }

    async fn publish_manifest_cid_inner(
        &self,
        manifest_cid: &str,
        sequence: u64,
        canonicality_lease: Option<ChainCanonicalityLease>,
    ) -> Result<IpnsPublication, IpnsError> {
        let (response_tx, response_rx) = oneshot::channel();
        let deadline = time::Instant::now() + self.publish_timeout;
        let request = PublishRequest {
            manifest_cid: manifest_cid.to_string(),
            sequence,
            timeout: self.publish_timeout,
            deadline,
            not_before: time::Instant::now(),
            attempts_started: 0,
            response: response_tx,
            canonicality_lease,
        };

        time::timeout_at(deadline, self.requests.send(request))
            .await
            .map_err(|_| IpnsError::Timeout(self.publish_timeout))?
            .map_err(|_| IpnsError::PublisherUnavailable)?;

        time::timeout_at(deadline, response_rx)
            .await
            .map_err(|_| IpnsError::Timeout(self.publish_timeout))?
            .map_err(|_| IpnsError::PublisherResponseDropped)?
    }
}

#[derive(Debug)]
pub struct PublisherIdentities {
    pub v4_poi: PeerId,
    pub chain_indexed: PeerId,
    pub legacy_poi: PeerId,
    pub amount_statistics: PeerId,
    pub site_lists: PeerId,
}

/// Rejects a v4 POI identity equal to the chain-indexed one, and an amount-statistics or
/// site-list identity equal to any of the others.
pub fn validate_publisher_identities(identities: &PublisherIdentities) -> Result<(), IpnsError> {
    let PublisherIdentities {
        v4_poi,
        chain_indexed,
        legacy_poi,
        amount_statistics,
        site_lists,
    } = *identities;
    let rejected_pairs = [
        ("v4 POI", v4_poi, "chain-indexed", chain_indexed),
        (
            "amount-statistics",
            amount_statistics,
            "chain-indexed",
            chain_indexed,
        ),
        (
            "amount-statistics",
            amount_statistics,
            "legacy POI",
            legacy_poi,
        ),
        ("amount-statistics", amount_statistics, "v4 POI", v4_poi),
        ("site-lists", site_lists, "chain-indexed", chain_indexed),
        ("site-lists", site_lists, "legacy POI", legacy_poi),
        ("site-lists", site_lists, "v4 POI", v4_poi),
        (
            "site-lists",
            site_lists,
            "amount-statistics",
            amount_statistics,
        ),
    ];
    for (left, peer_id, right, other) in rejected_pairs {
        if peer_id == other {
            return Err(IpnsError::PublisherIdentityCollision {
                left,
                right,
                peer_id,
            });
        }
    }

    Ok(())
}

impl IpnsPublisherTask {
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) -> Result<(), IpnsError> {
        if *shutdown.borrow() {
            return Ok(());
        }
        let mut swarm = build_swarm(&self.keypair, &self.config)?;
        dial_bootstrap_peers(&mut swarm, &self.config)?;
        start_bootstrap(&mut swarm);

        info!(
            peer_id = %self.peer_id,
            ipns_name = %ipns_name(self.peer_id)?,
            "started IPNS publisher DHT service"
        );

        let mut bootstrap_interval = time::interval_at(
            time::Instant::now() + IPNS_REBOOTSTRAP_INTERVAL,
            IPNS_REBOOTSTRAP_INTERVAL,
        );
        bootstrap_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut pending = VecDeque::new();
        let mut active = None;
        let mut bootstrap_completed = false;

        loop {
            if *shutdown.borrow() {
                return Ok(());
            }
            let now = time::Instant::now();
            expire_active_publish(&mut active, now);
            maybe_start_publish(
                &self.keypair,
                &self.config,
                &mut swarm,
                &mut pending,
                &mut active,
                bootstrap_completed,
                now,
            );
            let next_wake = next_publish_wake(&pending, active.as_ref(), time::Instant::now());

            tokio::select! {
                biased;
                result = shutdown.changed() => {
                    if result.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
                () = sleep_until_wake(next_wake), if next_wake.is_some() => {}
                _ = bootstrap_interval.tick() => {
                    dial_bootstrap_peers(&mut swarm, &self.config)?;
                    start_bootstrap(&mut swarm);
                }
                request = self.requests.recv() => {
                    match request {
                        Some(request) => {
                            pending.push_back(request);
                            if !has_enough_connected_peers_for_publish(&swarm, bootstrap_completed) {
                                dial_bootstrap_peers(&mut swarm, &self.config)?;
                                start_bootstrap(&mut swarm);
                            }
                        }
                        None => return Ok(()),
                    }
                }
                event = swarm.select_next_some() => {
                    handle_swarm_event(
                        event,
                        &self.keypair,
                        &self.config,
                        &mut swarm,
                        &mut pending,
                        &mut active,
                        &mut bootstrap_completed,
                    );
                }
            }
        }
    }
}

#[derive(Debug)]
struct ActivePublish {
    query_id: kad::QueryId,
    request: PublishRequest,
    publication: IpnsPublication,
    started_at: time::Instant,
}

impl PublishRequest {
    fn is_expired(&self, now: time::Instant) -> bool {
        now >= self.deadline
    }

    fn may_expire_while_active(&self, now: time::Instant) -> bool {
        self.canonicality_lease.is_none() && self.is_expired(now)
    }

    fn respond(self, result: Result<IpnsPublication, IpnsError>) {
        let _ = self.response.send(result);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpnsPublication {
    pub peer_id: PeerId,
    pub ipns_name: String,
    pub value: String,
    pub sequence: u64,
}

#[derive(Debug, Clone)]
pub struct SignedIpnsRecord {
    pub peer_id: PeerId,
    pub ipns_name: String,
    pub record_key: RecordKey,
    pub value: String,
    pub sequence: u64,
    pub bytes: Vec<u8>,
}

pub fn build_signed_record(
    keypair: &identity::Keypair,
    manifest_cid: &str,
    record_lifetime: Duration,
    record_ttl: Duration,
    sequence: u64,
) -> Result<SignedIpnsRecord, IpnsError> {
    let peer_id = PeerId::from(keypair.public());
    let value = manifest_ipfs_path(manifest_cid)?;
    let lifetime =
        chrono::Duration::from_std(record_lifetime).map_err(IpnsError::RecordLifetimeOutOfRange)?;
    let ttl = duration_nanos(record_ttl)?;
    let ipns_record = IpnsRecord::new(keypair, value.as_bytes(), lifetime, sequence, ttl)
        .map_err(IpnsError::CreateRecord)?;
    ipns_record
        .verify(peer_id)
        .map_err(IpnsError::VerifyRecord)?;
    let bytes = ipns_record.encode().map_err(IpnsError::EncodeRecord)?;

    Ok(SignedIpnsRecord {
        peer_id,
        ipns_name: ipns_name(peer_id)?,
        record_key: ipns_record_key(peer_id),
        value,
        sequence,
        bytes,
    })
}

pub async fn resolve_manifest_cid(
    peer_id: PeerId,
    config: &IpnsPublisherConfig,
) -> Result<String, IpnsError> {
    let timeout = config.publish_timeout;
    time::timeout(timeout, resolve_record(peer_id, config))
        .await
        .map_err(|_| IpnsError::Timeout(timeout))?
}

#[must_use]
pub fn ipns_record_key(peer_id: PeerId) -> RecordKey {
    RecordKey::new(&ipns_record_key_bytes(peer_id))
}

#[must_use]
pub fn ipns_record_key_bytes(peer_id: PeerId) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(IPNS_RECORD_KEY_PREFIX.len() + peer_id.to_bytes().len());
    bytes.extend_from_slice(IPNS_RECORD_KEY_PREFIX);
    bytes.extend_from_slice(&peer_id.to_bytes());
    bytes
}

pub fn ipns_name(peer_id: PeerId) -> Result<String, IpnsError> {
    let cid = Cid::new_v1(LIBP2P_KEY_CODEC, *peer_id.as_ref());
    cid.to_string_of_base(Base::Base36Lower)
        .map_err(IpnsError::IpnsName)
}

pub fn v4_poi_public_identity(
    poi_publisher_signing_key: &SigningKey,
) -> Result<DerivedPublicIdentity, IpnsError> {
    derived_public_identity(poi_publisher_signing_key, V4_POI_IPNS_KDF_INFO)
}

pub fn amount_statistics_public_identity(
    chain_indexed_publisher_signing_key: &SigningKey,
) -> Result<DerivedPublicIdentity, IpnsError> {
    derived_public_identity(
        chain_indexed_publisher_signing_key,
        AMOUNT_STATISTICS_IPNS_KDF_INFO,
    )
}

pub fn site_lists_public_identity(
    chain_indexed_publisher_signing_key: &SigningKey,
) -> Result<DerivedPublicIdentity, IpnsError> {
    derived_public_identity(
        chain_indexed_publisher_signing_key,
        SITE_LISTS_IPNS_KDF_INFO,
    )
}

/// Peer ID of the identity that uses the signing key directly, as the legacy POI and
/// chain-indexed publishers do.
pub fn signing_key_peer_id(signing_key: &SigningKey) -> Result<PeerId, IpnsError> {
    let keypair = identity_keypair_from_signing_key(signing_key)?;
    Ok(PeerId::from(keypair.public()))
}

fn derived_public_identity(
    input_key: &SigningKey,
    info: &[u8],
) -> Result<DerivedPublicIdentity, IpnsError> {
    let keypair = derived_identity_keypair(input_key, info)?;
    let ed25519_public_key = keypair
        .public()
        .try_into_ed25519()
        .map_err(|_| IpnsError::UnexpectedIdentityType)?
        .to_bytes();
    let peer_id = PeerId::from(keypair.public());

    Ok(DerivedPublicIdentity {
        ed25519_public_key,
        peer_id,
        ipns_name: ipns_name(peer_id)?,
    })
}

fn identity_keypair_from_signing_key(
    signing_key: &SigningKey,
) -> Result<identity::Keypair, IpnsError> {
    let mut seed = Zeroizing::new(signing_key.to_bytes());
    identity::Keypair::ed25519_from_bytes(&mut *seed).map_err(IpnsError::Identity)
}

fn derived_identity_keypair(
    input_key: &SigningKey,
    info: &[u8],
) -> Result<identity::Keypair, IpnsError> {
    let input_seed = Zeroizing::new(input_key.to_bytes());
    let (mut prk, hkdf) = Hkdf::<Sha256>::extract(Some(V4_POI_IPNS_KDF_SALT), input_seed.as_ref());
    prk.as_mut_slice().zeroize();
    let mut child_seed = Zeroizing::new([0_u8; 32]);
    hkdf.expand(info, &mut *child_seed)
        .map_err(|_| IpnsError::KdfOutputLength)?;
    drop(hkdf);
    identity::Keypair::ed25519_from_bytes(&mut *child_seed).map_err(IpnsError::Identity)
}

fn maybe_start_publish(
    keypair: &identity::Keypair,
    config: &IpnsPublisherConfig,
    swarm: &mut KadSwarm,
    pending: &mut VecDeque<PublishRequest>,
    active: &mut Option<ActivePublish>,
    bootstrap_completed: bool,
    now: time::Instant,
) {
    discard_unpublishable_pending(pending, now);
    if active.is_some()
        || pending.is_empty()
        || !has_enough_connected_peers_for_publish(swarm, bootstrap_completed)
    {
        return;
    }
    if pending
        .front()
        .is_some_and(|request| request.not_before > now)
    {
        return;
    }

    let mut request = pending
        .pop_front()
        .expect("pending publish queue checked as non-empty");
    request.attempts_started = request.attempts_started.saturating_add(1);
    let signed_record = match build_signed_record(
        keypair,
        &request.manifest_cid,
        config.record_lifetime,
        config.record_ttl,
        request.sequence,
    ) {
        Ok(record) => record,
        Err(error) => {
            request.respond(Err(error));
            return;
        }
    };
    let record = Record::new(
        signed_record.record_key.clone(),
        signed_record.bytes.clone(),
    );
    let query_id = match swarm.behaviour_mut().kad.put_record(record, Quorum::One) {
        Ok(query_id) => query_id,
        Err(error) => {
            request.respond(Err(IpnsError::Store(error)));
            return;
        }
    };

    info!(
        manifest_cid = %request.manifest_cid,
        peer_id = %signed_record.peer_id,
        ipns_name = %signed_record.ipns_name,
        sequence = request.sequence,
        attempt = request.attempts_started,
        "started IPNS DHT put_record"
    );

    *active = Some(ActivePublish {
        query_id,
        publication: IpnsPublication {
            peer_id: signed_record.peer_id,
            ipns_name: signed_record.ipns_name,
            value: signed_record.value,
            sequence: signed_record.sequence,
        },
        started_at: time::Instant::now(),
        request,
    });
}

fn handle_swarm_event(
    event: SwarmEvent<IpnsBehaviourEvent>,
    keypair: &identity::Keypair,
    config: &IpnsPublisherConfig,
    swarm: &mut KadSwarm,
    pending: &mut VecDeque<PublishRequest>,
    active: &mut Option<ActivePublish>,
    bootstrap_completed: &mut bool,
) {
    match event {
        SwarmEvent::Behaviour(IpnsBehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
            id,
            result: kad::QueryResult::PutRecord(result),
            ..
        })) if active
            .as_ref()
            .is_some_and(|publish| publish.query_id == id) =>
        {
            let publish = active
                .take()
                .expect("active publish checked to match query id");
            match result {
                Ok(_) => {
                    info!(
                        peer_id = %publish.publication.peer_id,
                        ipns_name = %publish.publication.ipns_name,
                        value = %publish.publication.value,
                        sequence = publish.publication.sequence,
                        elapsed = ?publish.started_at.elapsed(),
                        "published manifest CID to IPNS"
                    );
                    publish.request.respond(Ok(publish.publication));
                }
                Err(error) => {
                    let now = time::Instant::now();
                    let attempt = publish.request.attempts_started;
                    if publish.request.is_expired(now) {
                        warn!(?error, attempt, "IPNS DHT put_record failed after deadline");
                        let timeout = publish.request.timeout;
                        publish.request.respond(Err(IpnsError::Timeout(timeout)));
                    } else if let Some(retry_at) = next_retry_at(&publish.request, now) {
                        let retry_in = retry_at.saturating_duration_since(now);
                        warn!(
                            ?error,
                            attempt,
                            ?retry_in,
                            "IPNS DHT put_record failed; retrying before deadline"
                        );
                        let mut request = publish.request;
                        request.not_before = retry_at;
                        pending.push_front(request);
                        if let Err(error) = dial_bootstrap_peers(swarm, config) {
                            warn!(?error, "failed to dial IPNS bootstrap peers before retry");
                        }
                        start_bootstrap(swarm);
                    } else {
                        warn!(
                            ?error,
                            attempt, "IPNS DHT put_record failed; deadline exhausted"
                        );
                        publish
                            .request
                            .respond(Err(IpnsError::PutRecord(Box::new(error))));
                    }
                }
            }
            maybe_start_publish(
                keypair,
                config,
                swarm,
                pending,
                active,
                *bootstrap_completed,
                time::Instant::now(),
            );
        }
        SwarmEvent::Behaviour(IpnsBehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
            result: kad::QueryResult::Bootstrap(result),
            step,
            ..
        })) => match result {
            Ok(status) => {
                debug!(
                    peer_id = %status.peer,
                    remaining = status.num_remaining,
                    step = step.count,
                    last = step.last,
                    "IPNS DHT bootstrap progressed"
                );
                if step.last {
                    *bootstrap_completed = true;
                    debug!("IPNS DHT bootstrap completed");
                    maybe_start_publish(
                        keypair,
                        config,
                        swarm,
                        pending,
                        active,
                        *bootstrap_completed,
                        time::Instant::now(),
                    );
                }
            }
            Err(error) => {
                warn!(?error, "IPNS DHT bootstrap failed");
            }
        },
        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
            debug!(%peer_id, "IPNS publisher connected to DHT peer");
            maybe_start_publish(
                keypair,
                config,
                swarm,
                pending,
                active,
                *bootstrap_completed,
                time::Instant::now(),
            );
        }
        SwarmEvent::ConnectionClosed { peer_id, .. } => {
            debug!(%peer_id, "IPNS publisher disconnected from DHT peer");
        }
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            debug!(
                ?peer_id,
                ?error,
                "IPNS publisher failed to connect to DHT peer"
            );
        }
        _ => {}
    }
}

fn expire_active_publish(active: &mut Option<ActivePublish>, now: time::Instant) {
    let Some(publish) = active.take_if(|publish| publish.request.may_expire_while_active(now))
    else {
        return;
    };
    debug!(
        manifest_cid = %publish.request.manifest_cid,
        sequence = publish.request.sequence,
        attempt = publish.request.attempts_started,
        "expired active IPNS publish request"
    );
    let timeout = publish.request.timeout;
    publish.request.respond(Err(IpnsError::Timeout(timeout)));
}

fn discard_unpublishable_pending(pending: &mut VecDeque<PublishRequest>, now: time::Instant) {
    let mut retained = VecDeque::with_capacity(pending.len());
    while let Some(request) = pending.pop_front() {
        if request.response.is_closed() {
            debug!(
                manifest_cid = %request.manifest_cid,
                sequence = request.sequence,
                "dropped canceled IPNS publish request"
            );
        } else if request.is_expired(now) {
            debug!(
                manifest_cid = %request.manifest_cid,
                sequence = request.sequence,
                "expired pending IPNS publish request"
            );
            let timeout = request.timeout;
            request.respond(Err(IpnsError::Timeout(timeout)));
        } else {
            retained.push_back(request);
        }
    }
    *pending = retained;
}

fn next_publish_wake(
    pending: &VecDeque<PublishRequest>,
    active: Option<&ActivePublish>,
    now: time::Instant,
) -> Option<time::Instant> {
    let mut wake = active
        .filter(|publish| publish.request.canonicality_lease.is_none())
        .map(|publish| publish.request.deadline);
    for request in pending {
        if request.response.is_closed() {
            continue;
        }
        wake = Some(earliest_instant(wake, request.deadline));
    }
    if let Some(request) = pending
        .front()
        .filter(|request| !request.response.is_closed() && request.not_before > now)
    {
        wake = Some(earliest_instant(wake, request.not_before));
    }
    wake
}

fn earliest_instant(current: Option<time::Instant>, candidate: time::Instant) -> time::Instant {
    current.map_or(candidate, |current| current.min(candidate))
}

fn next_retry_at(request: &PublishRequest, now: time::Instant) -> Option<time::Instant> {
    if request.response.is_closed() || request.is_expired(now) {
        return None;
    }
    let remaining = request.deadline.duration_since(now);
    if remaining <= IPNS_MIN_RETRY_REMAINING {
        return None;
    }
    let delay = retry_delay(request.attempts_started);
    let max_delay = remaining.saturating_sub(IPNS_MIN_RETRY_REMAINING);
    Some(now + delay.min(max_delay))
}

fn retry_delay(attempts_started: u32) -> Duration {
    let index = attempts_started
        .saturating_sub(1)
        .min((IPNS_PUBLISH_RETRY_DELAYS.len() - 1) as u32) as usize;
    IPNS_PUBLISH_RETRY_DELAYS[index]
}

async fn sleep_until_wake(wake: Option<time::Instant>) {
    if let Some(wake) = wake {
        time::sleep_until(wake).await;
    }
}

fn start_bootstrap(swarm: &mut KadSwarm) {
    match swarm.behaviour_mut().kad.bootstrap() {
        Ok(query_id) => debug!(?query_id, "started IPNS DHT bootstrap"),
        Err(error) => warn!(?error, "failed to start IPNS DHT bootstrap"),
    }
}

fn has_enough_connected_peers_for_publish(swarm: &KadSwarm, bootstrap_completed: bool) -> bool {
    let connected_peers = swarm.network_info().num_peers();
    if bootstrap_completed {
        connected_peers > 0
    } else {
        connected_peers >= IPNS_MIN_CONNECTED_PEERS_FOR_PUBLISH
    }
}

async fn resolve_record(
    peer_id: PeerId,
    config: &IpnsPublisherConfig,
) -> Result<String, IpnsError> {
    let resolver_keypair = identity::Keypair::generate_ed25519();
    let mut swarm = build_swarm(&resolver_keypair, config)?;
    dial_bootstrap_peers(&mut swarm, config)?;
    start_bootstrap(&mut swarm);
    let record_key = ipns_record_key(peer_id);
    let query_id = swarm.behaviour_mut().kad.get_record(record_key.clone());

    loop {
        match swarm.select_next_some().await {
            SwarmEvent::Behaviour(IpnsBehaviourEvent::Kad(
                kad::Event::OutboundQueryProgressed {
                    id,
                    result: kad::QueryResult::GetRecord(result),
                    ..
                },
            )) if id == query_id => match result {
                Ok(GetRecordOk::FoundRecord(peer_record)) => {
                    if peer_record.record.key == record_key {
                        return decode_manifest_cid(&peer_record.record.value, peer_id);
                    }
                }
                Ok(GetRecordOk::FinishedWithNoAdditionalRecord { .. }) => {
                    return Err(IpnsError::ResolveNoRecord);
                }
                Err(error) => return Err(IpnsError::GetRecord(Box::new(error))),
            },
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                debug!(%peer_id, "IPNS resolver connected to DHT peer");
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                debug!(
                    ?peer_id,
                    ?error,
                    "IPNS resolver failed to connect to DHT peer"
                );
            }
            _ => {}
        }
    }
}

fn build_swarm(
    keypair: &identity::Keypair,
    config: &IpnsPublisherConfig,
) -> Result<KadSwarm, IpnsError> {
    let local_peer_id = PeerId::from(keypair.public());
    let transport = build_transport(keypair)?;
    let store = MemoryStore::new(local_peer_id);
    let mut kad_config = kad::Config::new(StreamProtocol::new(IPFS_KAD_PROTOCOL));
    kad_config
        .set_query_timeout(config.publish_timeout)
        .set_record_ttl(Some(config.record_lifetime))
        .set_publication_interval(None)
        .set_periodic_bootstrap_interval(None);

    let mut kad = kad::Behaviour::with_config(local_peer_id, store, kad_config);
    kad.set_mode(Some(kad::Mode::Client));
    let behaviour = IpnsBehaviour {
        kad,
        limits: connection_limits::Behaviour::new(
            connection_limits::ConnectionLimits::default()
                .with_max_established(Some(IPNS_MAX_ESTABLISHED_CONNECTIONS))
                .with_max_established_outgoing(Some(IPNS_MAX_ESTABLISHED_CONNECTIONS))
                .with_max_established_per_peer(Some(1)),
        ),
    };

    let mut swarm = Swarm::new(
        transport,
        behaviour,
        local_peer_id,
        libp2p::swarm::Config::with_tokio_executor(),
    );

    add_bootstrap_addresses(&mut swarm, config)?;

    Ok(swarm)
}

fn add_bootstrap_addresses(
    swarm: &mut KadSwarm,
    config: &IpnsPublisherConfig,
) -> Result<(), IpnsError> {
    for addr in &config.bootstrap_peers {
        let peer_id = peer_id_from_addr(addr)?;
        swarm
            .behaviour_mut()
            .kad
            .add_address(&peer_id, addr.clone());
    }

    Ok(())
}

fn dial_bootstrap_peers(
    swarm: &mut KadSwarm,
    config: &IpnsPublisherConfig,
) -> Result<(), IpnsError> {
    for addr in &config.bootstrap_peers {
        let peer_id = peer_id_from_addr(addr)?;
        match swarm.dial(addr.clone()) {
            Ok(()) => debug!(%peer_id, addr = %addr, "dialing IPNS bootstrap peer"),
            Err(error) => debug!(
                %peer_id,
                addr = %addr,
                ?error,
                "could not start IPNS bootstrap peer dial"
            ),
        }
    }

    Ok(())
}

fn build_transport(keypair: &identity::Keypair) -> Result<IpnsTransport, IpnsError> {
    let tcp_transport = dns::tokio::Transport::system(tcp::tokio::Transport::new(
        tcp::Config::default().nodelay(true),
    ))
    .map_err(IpnsError::Dns)?
    .upgrade(upgrade::Version::V1)
    .authenticate(noise::Config::new(keypair).map_err(IpnsError::Noise)?)
    .multiplex(yamux::Config::default())
    .timeout(Duration::from_secs(20))
    .boxed();

    Ok(tcp_transport)
}

fn peer_id_from_addr(addr: &Multiaddr) -> Result<PeerId, IpnsError> {
    match addr.iter().last() {
        Some(Protocol::P2p(peer_id)) => Ok(peer_id),
        _ => Err(IpnsError::MissingPeerId(addr.clone())),
    }
}

fn manifest_ipfs_path(manifest_cid: &str) -> Result<String, IpnsError> {
    let trimmed = manifest_cid.trim();
    let cid = trimmed.strip_prefix(IPFS_PATH_PREFIX).unwrap_or(trimmed);
    let _parsed = Cid::try_from(cid).map_err(|source| IpnsError::InvalidManifestCid {
        cid: cid.to_string(),
        source,
    })?;
    Ok(format!("{IPFS_PATH_PREFIX}{cid}"))
}

fn decode_manifest_cid(record_bytes: &[u8], peer_id: PeerId) -> Result<String, IpnsError> {
    let record = IpnsRecord::decode(record_bytes).map_err(IpnsError::DecodeRecord)?;
    record.verify(peer_id).map_err(IpnsError::VerifyRecord)?;
    let data = record.data().map_err(IpnsError::ReadRecordData)?;
    let value = str::from_utf8(data.value()).map_err(IpnsError::RecordValueUtf8)?;
    Ok(value
        .strip_prefix(IPFS_PATH_PREFIX)
        .unwrap_or(value)
        .to_string())
}

fn duration_nanos(duration: Duration) -> Result<u64, IpnsError> {
    duration
        .as_nanos()
        .try_into()
        .map_err(|_| IpnsError::RecordTtlTooLarge(duration))
}

#[derive(Debug, Error)]
pub enum IpnsError {
    #[error("invalid IPNS bootstrap multiaddr {addr}")]
    InvalidBootstrapAddress {
        addr: String,
        #[source]
        source: libp2p::multiaddr::Error,
    },
    #[error("IPNS bootstrap multiaddr is missing a /p2p peer id: {0}")]
    MissingPeerId(Multiaddr),
    #[error("publisher signing key cannot be converted to a libp2p ed25519 identity")]
    Identity(#[source] identity::DecodingError),
    #[error("publisher identity is not ed25519")]
    UnexpectedIdentityType,
    #[error("IPNS HKDF output length is invalid")]
    KdfOutputLength,
    #[error("{left} and {right} publisher identities collide at peer ID {peer_id}")]
    PublisherIdentityCollision {
        left: &'static str,
        right: &'static str,
        peer_id: PeerId,
    },
    #[error("invalid manifest CID {cid}")]
    InvalidManifestCid {
        cid: String,
        #[source]
        source: cid::Error,
    },
    #[error("failed to encode publisher peer id as an IPNS name")]
    IpnsName(#[source] cid::Error),
    #[error("IPNS record lifetime is out of range")]
    RecordLifetimeOutOfRange(#[source] chrono::OutOfRangeError),
    #[error("IPNS record TTL {0:?} is too large for a u64 nanosecond field")]
    RecordTtlTooLarge(Duration),
    #[error("failed to create signed IPNS record")]
    CreateRecord(#[source] std::io::Error),
    #[error("failed to verify signed IPNS record")]
    VerifyRecord(#[source] std::io::Error),
    #[error("failed to encode signed IPNS record")]
    EncodeRecord(#[source] std::io::Error),
    #[error("failed to decode IPNS record from DHT response")]
    DecodeRecord(#[source] std::io::Error),
    #[error("failed to read signed IPNS record data")]
    ReadRecordData(#[source] std::io::Error),
    #[error("failed to build DNS transport for IPNS publisher")]
    Dns(#[source] std::io::Error),
    #[error("failed to build noise transport config for IPNS publisher")]
    Noise(#[source] noise::Error),
    #[error("failed to store IPNS record in local Kademlia store")]
    Store(#[from] kad::store::Error),
    #[error("failed to dial IPNS bootstrap peer {peer_id} at {addr}")]
    DialBootstrap {
        peer_id: PeerId,
        addr: Multiaddr,
        #[source]
        source: Box<DialError>,
    },
    #[error("IPNS DHT operation timed out after {0:?}")]
    Timeout(Duration),
    #[error("IPNS publisher service is not running")]
    PublisherUnavailable,
    #[error("IPNS publisher service dropped the publication response")]
    PublisherResponseDropped,
    #[error("IPNS DHT put_record failed")]
    PutRecord(#[source] Box<kad::PutRecordError>),
    #[error("IPNS DHT get_record failed")]
    GetRecord(#[source] Box<kad::GetRecordError>),
    #[error("IPNS DHT resolve completed without a record")]
    ResolveNoRecord,
    #[error("IPNS record value is not UTF-8")]
    RecordValueUtf8(#[source] str::Utf8Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_RAW_CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    const VECTOR_ROOT_SEED: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const VECTOR_CHILD_PUBLIC_KEY: [u8; 32] = [
        0x56, 0xf6, 0xdf, 0x31, 0x02, 0xdf, 0x04, 0x67, 0xda, 0x6a, 0x5a, 0xdc, 0x7e, 0xf6, 0xff,
        0x57, 0x7f, 0xab, 0xf2, 0x94, 0x4f, 0xd1, 0xbd, 0x60, 0x6f, 0x6a, 0x47, 0x46, 0x4f, 0x22,
        0xab, 0xc9,
    ];
    const VECTOR_PEER_ID: &str = "12D3KooWFfqZkgZyH41hEVExsTkwAEVk9bTmHdLTP99uD1uwWo52";
    const VECTOR_IPNS_NAME: &str = "k51qzi5uqu5dicmabkge4lkunc4bkd198u9xicp5espmw5zdzbafkez7hyh5ft";
    const AMOUNT_STATISTICS_VECTOR_PUBLIC_KEY: [u8; 32] = [
        0xb8, 0x4d, 0x44, 0x01, 0x79, 0x83, 0x43, 0x9e, 0x44, 0xb5, 0x9b, 0xbf, 0xae, 0x5b, 0x48,
        0x11, 0x21, 0xb7, 0x9e, 0xa0, 0xf4, 0xbf, 0xaa, 0xe2, 0x58, 0xdf, 0x8a, 0x08, 0x31, 0x77,
        0xf0, 0x24,
    ];
    const AMOUNT_STATISTICS_VECTOR_PEER_ID: &str =
        "12D3KooWNDoX5GvtCYZxq61RPNan5DkcCja5DnosB6bbJByTEtL3";
    const AMOUNT_STATISTICS_VECTOR_IPNS_NAME: &str =
        "k51qzi5uqu5dkryf96orv3p8eanrw5v1fcluj6e0aw7t8kuexerybwex6p3y1w";
    const SITE_LISTS_VECTOR_PUBLIC_KEY: [u8; 32] = [
        0xeb, 0x80, 0xb2, 0xcf, 0x71, 0x56, 0x58, 0xa1, 0xff, 0x4d, 0x0e, 0x1c, 0x2b, 0xb3, 0xd0,
        0xb9, 0x30, 0x3e, 0xf3, 0xc1, 0x86, 0xad, 0x09, 0xaf, 0x2c, 0x4c, 0x94, 0x29, 0xdb, 0x65,
        0x30, 0x3d,
    ];
    const SITE_LISTS_VECTOR_PEER_ID: &str = "12D3KooWRffoKLRbSgVU3KBptF3NZyhgAtiMtrtaWaaSiqFcs9kY";
    const SITE_LISTS_VECTOR_IPNS_NAME: &str =
        "k51qzi5uqu5dm1wa9bt018ch9jb5lju9hmczajllsxryjnhp9b78bk2ek2jayl";

    #[test]
    fn v4_poi_hkdf_vector_matches_shared_public_identity() {
        assert_eq!(
            V4_POI_IPNS_KDF_SALT,
            b"railgun-indexer/ipns-key-derivation/v1"
        );
        assert_eq!(V4_POI_IPNS_KDF_INFO, b"poi-artifact/chunked-manifest/v4");
        let root_key = SigningKey::from_bytes(&VECTOR_ROOT_SEED);
        let identity = v4_poi_public_identity(&root_key).expect("v4 public identity");
        let legacy_keypair =
            identity_keypair_from_signing_key(&root_key).expect("legacy identity keypair");
        let legacy_peer_id = PeerId::from(legacy_keypair.public());

        assert_eq!(identity.ed25519_public_key, VECTOR_CHILD_PUBLIC_KEY);
        assert_eq!(identity.peer_id.to_string(), VECTOR_PEER_ID);
        assert_eq!(identity.ipns_name, VECTOR_IPNS_NAME);
        assert_ne!(identity.peer_id, legacy_peer_id);
    }

    #[test]
    fn altered_v4_poi_hkdf_domains_produce_different_identities() {
        let production = test_derived_publisher(
            &VECTOR_ROOT_SEED,
            V4_POI_IPNS_KDF_SALT,
            V4_POI_IPNS_KDF_INFO,
        );
        let altered_salt = test_derived_publisher(
            &VECTOR_ROOT_SEED,
            b"railgun-indexer/ipns-key-derivation/v2",
            V4_POI_IPNS_KDF_INFO,
        );
        let altered_info = test_derived_publisher(
            &VECTOR_ROOT_SEED,
            V4_POI_IPNS_KDF_SALT,
            b"poi-artifact/chunked-manifest/v5",
        );

        assert_ne!(production.peer_id(), altered_salt.peer_id());
        assert_ne!(production.peer_id(), altered_info.peer_id());
    }

    #[test]
    fn amount_statistics_hkdf_vector_matches_public_identity() {
        assert_eq!(
            AMOUNT_STATISTICS_IPNS_KDF_INFO,
            b"amount-statistics/snapshot-manifest/v1"
        );
        let chain_indexed_key = SigningKey::from_bytes(&VECTOR_ROOT_SEED);
        let identity =
            amount_statistics_public_identity(&chain_indexed_key).expect("statistics identity");

        assert_eq!(
            identity.ed25519_public_key,
            AMOUNT_STATISTICS_VECTOR_PUBLIC_KEY
        );
        assert_eq!(
            identity.peer_id.to_string(),
            AMOUNT_STATISTICS_VECTOR_PEER_ID
        );
        assert_eq!(identity.ipns_name, AMOUNT_STATISTICS_VECTOR_IPNS_NAME);

        let (publisher, _task) =
            IpnsPublisher::new_amount_statistics(&chain_indexed_key, test_config())
                .expect("statistics publisher");
        assert_eq!(publisher.peer_id(), identity.peer_id);
    }

    #[test]
    fn site_lists_hkdf_vector_matches_public_identity() {
        assert_eq!(SITE_LISTS_IPNS_KDF_INFO, b"site-lists/snapshot-manifest/v1");
        let chain_indexed_key = SigningKey::from_bytes(&VECTOR_ROOT_SEED);
        let identity = site_lists_public_identity(&chain_indexed_key).expect("site-list identity");

        assert_eq!(identity.ed25519_public_key, SITE_LISTS_VECTOR_PUBLIC_KEY);
        assert_eq!(identity.peer_id.to_string(), SITE_LISTS_VECTOR_PEER_ID);
        assert_eq!(identity.ipns_name, SITE_LISTS_VECTOR_IPNS_NAME);

        let (publisher, _task) = IpnsPublisher::new_site_lists(&chain_indexed_key, test_config())
            .expect("site-list publisher");
        assert_eq!(publisher.peer_id(), identity.peer_id);
    }

    #[test]
    fn every_publisher_identity_collision_is_rejected() {
        let distinct = || PublisherIdentities {
            v4_poi: test_peer_id(2),
            chain_indexed: test_peer_id(3),
            legacy_poi: test_peer_id(4),
            amount_statistics: test_peer_id(5),
            site_lists: test_peer_id(6),
        };
        validate_publisher_identities(&distinct()).expect("distinct identities");

        let collisions = [
            ("v4 POI", "chain-indexed"),
            ("amount-statistics", "chain-indexed"),
            ("amount-statistics", "legacy POI"),
            ("amount-statistics", "v4 POI"),
            ("site-lists", "chain-indexed"),
            ("site-lists", "legacy POI"),
            ("site-lists", "v4 POI"),
            ("site-lists", "amount-statistics"),
        ];
        for (expected_left, expected_right) in collisions {
            let mut identities = distinct();
            let peer_id = *publisher_identity_mut(&mut identities, expected_left);
            *publisher_identity_mut(&mut identities, expected_right) = peer_id;
            let error = validate_publisher_identities(&identities)
                .expect_err("colliding identities are rejected");
            assert!(
                matches!(
                    error,
                    IpnsError::PublisherIdentityCollision { left, right, .. }
                        if left == expected_left && right == expected_right
                ),
                "unexpected error: {error:?}"
            );
        }
    }

    fn publisher_identity_mut<'a>(
        identities: &'a mut PublisherIdentities,
        label: &str,
    ) -> &'a mut PeerId {
        match label {
            "v4 POI" => &mut identities.v4_poi,
            "chain-indexed" => &mut identities.chain_indexed,
            "legacy POI" => &mut identities.legacy_poi,
            "amount-statistics" => &mut identities.amount_statistics,
            "site-lists" => &mut identities.site_lists,
            _ => panic!("unknown publisher identity {label}"),
        }
    }

    #[test]
    fn signed_record_uses_publisher_key_and_ipfs_path_value() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let keypair = identity_keypair_from_signing_key(&signing_key).expect("identity keypair");
        let record = build_signed_record(
            &keypair,
            EMPTY_RAW_CID,
            Duration::from_hours(1),
            Duration::from_mins(1),
            42,
        )
        .expect("signed IPNS record");

        let decoded = IpnsRecord::decode(&record.bytes).expect("decode IPNS record");
        decoded
            .verify(record.peer_id)
            .expect("valid IPNS signature");
        let data = decoded.data().expect("signed data");

        assert_eq!(record.sequence, 42);
        assert_eq!(data.sequence(), 42);
        assert_eq!(data.value(), format!("/ipfs/{EMPTY_RAW_CID}").as_bytes());
        assert_eq!(
            record.record_key.to_vec(),
            ipns_record_key_bytes(record.peer_id)
        );
        assert!(record.ipns_name.starts_with('k'));
    }

    #[test]
    fn manifest_cid_accepts_ipfs_path_but_stores_single_path_prefix() {
        assert_eq!(
            manifest_ipfs_path(&format!("/ipfs/{EMPTY_RAW_CID}")).expect("valid cid"),
            format!("/ipfs/{EMPTY_RAW_CID}")
        );
    }

    #[tokio::test]
    async fn expired_pending_publish_request_is_failed_and_removed() {
        let now = time::Instant::now();
        let timeout = Duration::from_secs(1);
        let (response_tx, response_rx) = oneshot::channel();
        let mut pending = VecDeque::from([PublishRequest {
            manifest_cid: EMPTY_RAW_CID.to_string(),
            sequence: 1,
            timeout,
            deadline: now,
            not_before: now,
            attempts_started: 0,
            response: response_tx,
            canonicality_lease: None,
        }]);

        discard_unpublishable_pending(&mut pending, now + Duration::from_millis(1));

        assert!(pending.is_empty());
        match response_rx.await.expect("timeout response") {
            Err(IpnsError::Timeout(actual_timeout)) => assert_eq!(actual_timeout, timeout),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[tokio::test]
    async fn active_request_with_canonicality_lease_outlives_caller_deadline() {
        let now = time::Instant::now();
        let timeout = Duration::from_secs(1);
        let coordinator = crate::audit::ChainCanonicalityCoordinator::default();
        let lease = coordinator.publication_lease().await;
        let (response_tx, response_rx) = oneshot::channel();
        drop(response_rx);
        let request = PublishRequest {
            manifest_cid: EMPTY_RAW_CID.to_string(),
            sequence: 1,
            timeout,
            deadline: now,
            not_before: now,
            attempts_started: 1,
            response: response_tx,
            canonicality_lease: Some(lease),
        };

        assert!(!request.may_expire_while_active(now));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), coordinator.reorg_lease())
                .await
                .is_err(),
            "active request must retain canonicality lease"
        );
        drop(request);
        tokio::time::timeout(Duration::from_secs(1), coordinator.reorg_lease())
            .await
            .expect("lease was not released with active request");
    }

    #[test]
    fn canceled_pending_publish_request_is_removed() {
        let now = time::Instant::now();
        let timeout = Duration::from_secs(1);
        let (response_tx, response_rx) = oneshot::channel();
        drop(response_rx);
        let mut pending = VecDeque::from([PublishRequest {
            manifest_cid: EMPTY_RAW_CID.to_string(),
            sequence: 1,
            timeout,
            deadline: now + timeout,
            not_before: now,
            attempts_started: 0,
            response: response_tx,
            canonicality_lease: None,
        }]);

        discard_unpublishable_pending(&mut pending, now);

        assert!(pending.is_empty());
    }

    #[test]
    fn retry_delay_backs_off_and_caps() {
        assert_eq!(retry_delay(1), Duration::from_secs(2));
        assert_eq!(retry_delay(2), Duration::from_secs(5));
        assert_eq!(retry_delay(3), Duration::from_secs(10));
        assert_eq!(retry_delay(10), Duration::from_secs(10));
    }

    #[test]
    fn next_retry_at_stays_inside_request_deadline() {
        let now = time::Instant::now();
        let timeout = Duration::from_mins(1);
        let (response_tx, _response_rx) = oneshot::channel();
        let request = PublishRequest {
            manifest_cid: EMPTY_RAW_CID.to_string(),
            sequence: 1,
            timeout,
            deadline: now + Duration::from_secs(3),
            not_before: now,
            attempts_started: 3,
            response: response_tx,
            canonicality_lease: None,
        };

        let retry_at = next_retry_at(&request, now).expect("retry should fit before deadline");

        assert!(retry_at > now);
        assert!(retry_at <= request.deadline - IPNS_MIN_RETRY_REMAINING);
    }

    #[test]
    fn next_retry_at_stops_when_deadline_budget_is_exhausted() {
        let now = time::Instant::now();
        let timeout = Duration::from_mins(1);
        let (response_tx, _response_rx) = oneshot::channel();
        let request = PublishRequest {
            manifest_cid: EMPTY_RAW_CID.to_string(),
            sequence: 1,
            timeout,
            deadline: now + IPNS_MIN_RETRY_REMAINING,
            not_before: now,
            attempts_started: 1,
            response: response_tx,
            canonicality_lease: None,
        };

        assert_eq!(next_retry_at(&request, now), None);
    }

    #[test]
    fn canceled_active_publish_request_is_not_retried() {
        let now = time::Instant::now();
        let timeout = Duration::from_mins(1);
        let (response_tx, response_rx) = oneshot::channel();
        drop(response_rx);
        let request = PublishRequest {
            manifest_cid: EMPTY_RAW_CID.to_string(),
            sequence: 1,
            timeout,
            deadline: now + timeout,
            not_before: now,
            attempts_started: 1,
            response: response_tx,
            canonicality_lease: None,
        };

        assert_eq!(next_retry_at(&request, now), None);
    }

    #[test]
    fn next_publish_wake_uses_retry_time_without_spinning_when_ready() {
        let now = time::Instant::now();
        let timeout = Duration::from_mins(1);
        let (response_tx, _response_rx) = oneshot::channel();
        let mut pending = VecDeque::from([PublishRequest {
            manifest_cid: EMPTY_RAW_CID.to_string(),
            sequence: 1,
            timeout,
            deadline: now + timeout,
            not_before: now + Duration::from_secs(2),
            attempts_started: 1,
            response: response_tx,
            canonicality_lease: None,
        }]);

        assert_eq!(
            next_publish_wake(&pending, None, now),
            pending.front().map(|request| request.not_before)
        );

        pending.front_mut().expect("pending request").not_before = now;
        assert_eq!(next_publish_wake(&pending, None, now), Some(now + timeout));
    }

    #[tokio::test]
    async fn queued_publish_timeout_is_owned_by_publisher_task()
    -> Result<(), Box<dyn std::error::Error>> {
        let timeout = Duration::from_millis(10);
        let config = IpnsPublisherConfig {
            bootstrap_peers: Vec::new(),
            record_lifetime: Duration::from_hours(1),
            record_ttl: Duration::from_mins(1),
            publish_timeout: timeout,
        };
        let signing_key = SigningKey::from_bytes(&[11_u8; 32]);
        let (publisher, publisher_task) = IpnsPublisher::new(&signing_key, config)?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let publisher_task = tokio::spawn(async move { publisher_task.run(shutdown_rx).await });

        let result = publisher.publish_manifest_cid(EMPTY_RAW_CID, 1).await;

        let _ = shutdown_tx.send(true);
        publisher_task.await??;
        match result {
            Err(IpnsError::Timeout(actual_timeout)) => assert_eq!(actual_timeout, timeout),
            other => panic!("unexpected publish result: {other:?}"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_before_actor_start_admits_no_ipns_request()
    -> Result<(), Box<dyn std::error::Error>> {
        let signing_key = SigningKey::from_bytes(&[12_u8; 32]);
        let (publisher, publisher_task) = IpnsPublisher::new(&signing_key, test_config())?;
        let (_shutdown_tx, shutdown_rx) = watch::channel(true);

        publisher_task.run(shutdown_rx).await?;
        let result = publisher.publish_manifest_cid(EMPTY_RAW_CID, 1).await;

        assert!(matches!(result, Err(IpnsError::PublisherUnavailable)));
        Ok(())
    }

    fn test_config() -> IpnsPublisherConfig {
        IpnsPublisherConfig {
            bootstrap_peers: Vec::new(),
            record_lifetime: Duration::from_hours(1),
            record_ttl: Duration::from_mins(1),
            publish_timeout: Duration::from_secs(1),
        }
    }

    fn test_peer_id(seed_byte: u8) -> PeerId {
        signing_key_peer_id(&SigningKey::from_bytes(&[seed_byte; 32])).expect("test peer ID")
    }

    fn test_derived_publisher(root_seed: &[u8; 32], salt: &[u8], info: &[u8]) -> IpnsPublisher {
        let hkdf = Hkdf::<Sha256>::new(Some(salt), root_seed);
        let mut child_seed = Zeroizing::new([0_u8; 32]);
        hkdf.expand(info, &mut *child_seed)
            .expect("32-byte HKDF test output");
        let keypair =
            identity::Keypair::ed25519_from_bytes(&mut *child_seed).expect("derived test identity");
        IpnsPublisher::from_identity_keypair(keypair, test_config())
            .expect("test publisher")
            .0
    }
}
