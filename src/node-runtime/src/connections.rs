//! Peer connection admission, greeting checks, and lifecycle manager matching
//! node #115 `node/src/connections.rs` (`0x2accee0..0x2ad0db0`, `0x2ad0db0..0x2ad4db7`).

mod checkpoint;
mod cold_quorum;
mod evm_kvs;
mod quorum;
mod replay;
mod snapshot;
mod startup;

pub use checkpoint::{EvmCheckpointHome, EvmCheckpointStore};
pub use cold_quorum::{ColdQuorum, ColdSnapshot};
pub use evm_kvs::recv_evm_kvs_pages;
pub use quorum::{
    COLD_QUORUM_DIR, ColdQuorumArcPayload, INITIAL_NV_STREAM_GREETING_SRC, LoadedColdQuorum,
    SignatureListResult, StateMapPolicy, cold_quorum_path, load_cold_quorum, state_quorum,
    state_signature_quorum,
};
pub use replay::{ReplayConnections, ReplayEncodeError, ReplaySchedule};
pub use snapshot::{CachedGossipState, EvmKvsSource, GossipNext, GossipSession, GossipSnapshot};
pub use startup::{
    AdmittedState, GossipStateRestore, ReceivedGossipState, RestoredGossipState, StateQuorum,
    StateVote, TryGossipStateRestore,
};

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::{
    Chain, FirewallIps,
    gossip_config::GossipConfigInner,
    gossip_rpc::{ChildConnections, Counter, GossipConnectionLog, GossipRpc},
};
#[cfg(unix)]
use crate::{GossipConfigReloader, NodeError, gossip_config::GossipStartup};
use net_utils::{AbciStreamGreeting, FramedTcpStream, TcpError, gossip::TcpGreeting};
use node115_base::time::{NaiveDateTime, unix_millis, utc_now};

/// Observed `"connection_checks"` timeout constant at `0x2acd08c -> .rodata 0x4593d0` (`5.0`s).
pub const CONNECTION_CHECKS_TIMEOUT_SECS: f64 = 5.0;

/// Replica listener `"handle_node_connection"` timeout at `0x2ace646 -> .rodata 0x4594a0`
/// (`10_000_000_000.0`s).
pub const HANDLE_NODE_CONNECTION_TIMEOUT_SECS: f64 = 10_000_000_000.0;

/// Registered listener at 0x2ad2664 -> 0x459ac0. This is independent
/// of the initial five-second connection checks.
const REGISTERED_CONNECTION_AGE: Duration = Duration::from_secs(86_400);

/// The three admission rejection reasons at 0x644b090. Both connection
/// handlers use 3 to continue. This enum only represents the failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerRejectReason {
    MaxPeersReached = 0,
    NotValidatorOrSentry = 1,
    AbciStateRateLimited = 2,
}

impl PeerRejectReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaxPeersReached => "max peers reached",
            Self::NotValidatorOrSentry => "not validator or sentry",
            Self::AbciStateRateLimited => "abci state request rate limited",
        }
    }
}

// Node #115 0x5aabaf0 reads the tag and tail-calls Formatter::pad.
impl fmt::Display for PeerRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

/// Exact diagnostic reasons emitted by `node/src/connections.rs` (`0x6055b4..0x605781`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionRejectReason {
    ChecksTimedOut,
    NoQuorumYet,
    CouldNotReadGreeting,
    FailedToVerifyPeer,
    PeerAlreadyConnected,
    MaxConnectionAgeReached,
    PeerLimit(PeerRejectReason),
}

impl ConnectionRejectReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChecksTimedOut => "connection checks timed out",
            Self::NoQuorumYet => "closing gossip stream because no quorum yet",
            Self::CouldNotReadGreeting => "could not read tcp greeting",
            Self::FailedToVerifyPeer => "closing gossip stream because failed to verify peer",
            Self::PeerAlreadyConnected => "closing gossip stream because peer is already connected",
            Self::PeerLimit(reason) => reason.as_str(),
            Self::MaxConnectionAgeReached => "max connection age reached",
        }
    }
}

impl fmt::Display for ConnectionRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The caller supplies the two membership snapshots after their respective
/// updates. The startup chain stays independent of gossip file reloads.
#[derive(Clone, Copy, Debug)]
pub enum GossipPeerPolicy<'a> {
    Any,
    Restricted {
        chain: Chain,
        firewall_validators: &'a FirewallIps,
        sentries: &'a BTreeSet<Ipv4Addr>,
    },
}

impl GossipPeerPolicy<'_> {
    /// 0x5a62985..0x5a62ac8. A firewall miss on Testnet proceeds directly
    /// to capacity checking. Other chains consult sentry membership next.
    pub fn allows(self, peer: Ipv4Addr) -> bool {
        match self {
            Self::Any => true,
            Self::Restricted {
                chain,
                firewall_validators,
                sentries,
            } => {
                firewall_validators.is_allowed(peer)
                    || chain == Chain::Testnet
                    || sentries.contains(&peer)
            }
        }
    }
}

/// The two listener constructions at 0x2aecf5d and 0x2aed23e. This choice
/// belongs to local startup, never to a field in the peer's greeting.
pub enum GossipListener<'a> {
    WithoutRegistry,
    WithRegistry {
        connections: &'a mut ConnectionRegistry,
        policy: GossipPeerPolicy<'a>,
    },
    /// The registered listener with a thread per connection. The registry is
    /// locked for each decision and never while a peer is awaited.
    WithSharedRegistry {
        connections: &'a Mutex<ConnectionRegistry>,
        policy: GossipPeerPolicy<'a>,
    },
}

impl GossipListener<'_> {
    /// Run one decision on the registry, if this listener has one.
    fn registry<T>(
        &mut self,
        decide: impl FnOnce(&mut ConnectionRegistry, GossipPeerPolicy<'_>) -> T,
    ) -> Option<T> {
        match self {
            Self::WithoutRegistry => None,
            Self::WithRegistry {
                connections,
                policy,
            } => Some(decide(connections, *policy)),
            Self::WithSharedRegistry {
                connections,
                policy,
            } => Some(decide(
                &mut connections.lock().unwrap_or_else(|e| e.into_inner()),
                *policy,
            )),
        }
    }

    /// Native outer timer for this listener, starting after admission.
    pub fn handle_timeout(&self) -> Duration {
        match self {
            Self::WithoutRegistry => Duration::from_secs_f64(HANDLE_NODE_CONNECTION_TIMEOUT_SECS),
            Self::WithRegistry { .. } | Self::WithSharedRegistry { .. } => {
                REGISTERED_CONNECTION_AGE
            }
        }
    }

    /// Receive one framed greeting. Run verification lazily so malformed
    /// frames, absent admission state and early quorum errors do no work
    /// against the peer. The callback supplies the completed verify_peer result.
    pub fn admit_gossip_stream(
        mut self,
        stream: &mut FramedTcpStream,
        verify_peer: impl FnOnce(Ipv4Addr) -> bool,
        now: Instant,
    ) -> Result<TcpGreeting, ConnectionRejectReason> {
        self.check_greeting(
            stream,
            |ip| verify_peer(ip).then_some(()).ok_or_else(String::new),
            now,
            None,
        )
    }

    /// Resolve admission and send one #115 ABCI stream greeting. The
    /// state reader and the replica's live view are both lazy. Only the
    /// no-registry listener uses the three-word live view. A transport
    /// failure or a terminal state reply releases the new claim.
    pub fn serve_gossip_greeting(
        &mut self,
        stream: &mut FramedTcpStream,
        verify_peer: impl FnOnce(Ipv4Addr) -> bool,
        state: impl FnOnce() -> GossipSnapshot,
        replica_live: impl FnOnce() -> [u64; 3],
        now: Instant,
    ) -> Result<Result<GossipSession, ConnectionRejectReason>, TcpError> {
        self.serve_gossip_greeting_with(stream, verify_peer, state, replica_live, |_| {}, now)
    }

    /// As above, with the point where #115 adds the stream to its relay table
    /// (0x2ad2308): after admission and before the reply at 0x2ad2cb4. The
    /// caller takes the row out again if this does not return a live session.
    pub fn serve_gossip_greeting_with(
        &mut self,
        stream: &mut FramedTcpStream,
        verify_peer: impl FnOnce(Ipv4Addr) -> bool,
        state: impl FnOnce() -> GossipSnapshot,
        replica_live: impl FnOnce() -> [u64; 3],
        admitted: impl FnOnce(&TcpGreeting),
        now: Instant,
    ) -> Result<Result<GossipSession, ConnectionRejectReason>, TcpError> {
        self.serve_gossip_greeting_logged(
            stream,
            |ip| verify_peer(ip).then_some(()).ok_or_else(String::new),
            state,
            replica_live,
            admitted,
            now,
            None,
        )
    }

    /// Keep the result of the initial dial-back for the listener's error row.
    /// The accept loop has already recorded the peer before scheduling this handler.
    pub fn serve_gossip_greeting_logged(
        &mut self,
        stream: &mut FramedTcpStream,
        verify_peer: impl FnOnce(Ipv4Addr) -> Result<(), String>,
        state: impl FnOnce() -> GossipSnapshot,
        replica_live: impl FnOnce() -> [u64; 3],
        admitted: impl FnOnce(&TcpGreeting),
        now: Instant,
        log: Option<&GossipConnectionLog>,
    ) -> Result<Result<GossipSession, ConnectionRejectReason>, TcpError> {
        use ConnectionRejectReason::{NoQuorumYet, PeerLimit};
        use PeerRejectReason::{AbciStateRateLimited, MaxPeersReached, NotValidatorOrSentry};

        let request = match self.check_greeting(stream, verify_peer, now, log) {
            Ok(request) => request,
            Err(reason) => {
                // 0x2ad1c80 and 0x2ad1d8f. The other failures close silently.
                match reason {
                    PeerLimit(MaxPeersReached | NotValidatorOrSentry) => {
                        stream.send_bincode(AbciStreamGreeting::Kind4)?
                    }
                    PeerLimit(AbciStateRateLimited) => {
                        stream.send_bincode(AbciStreamGreeting::Kind5)?
                    }
                    NoQuorumYet => stream.send_bincode(AbciStreamGreeting::Kind2)?,
                    _ => {}
                }
                return Ok(Err(reason));
            }
        };

        admitted(&request);
        let registered = !matches!(self, Self::WithoutRegistry);
        let reply = if request.send_abci {
            state()
        } else if registered {
            GossipSnapshot {
                greeting: AbciStreamGreeting::Kind3.into(),
                source: None,
            }
        } else {
            GossipSnapshot::replica_live(replica_live())
        };
        let sent = stream.send_bincode(reply.greeting.as_ref());
        let next = if !request.send_abci {
            GossipNext::Stream
        } else if let Some(source) = reply.source {
            // +0x1279 is a listener flag, independent of broadcast_group.
            GossipNext::SendEvmKvs {
                source,
                close_after: registered,
            }
        } else {
            GossipNext::Close
        };
        if (sent.is_err() || next == GossipNext::Close)
            && let IpAddr::V4(ip) = stream.peer_addr().ip()
        {
            self.registry(|connections, _| connections.disconnect_stream(ip, now));
        }
        sent?;
        Ok(Ok(GossipSession { request, next }))
    }

    fn check_greeting(
        &mut self,
        stream: &mut FramedTcpStream,
        verify_peer: impl FnOnce(Ipv4Addr) -> Result<(), String>,
        now: Instant,
        log: Option<&GossipConnectionLog>,
    ) -> Result<TcpGreeting, ConnectionRejectReason> {
        let IpAddr::V4(peer) = stream.peer_addr().ip() else {
            return Err(ConnectionRejectReason::FailedToVerifyPeer);
        };
        let greeting: TcpGreeting = stream.recv_limited_bincode(1_000).map_err(|error| {
            if let Some(log) = log {
                log.record_read_error(peer, &error);
            }
            ConnectionRejectReason::CouldNotReadGreeting
        })?;
        // 0x2ad1760 precedes the selector test, quorum lookup and dial-back.
        if let Some(log) = log {
            log.record_greeting(peer, &greeting, utc_now);
        }
        let Some((has_quorum, peers)) = self.registry(|c, _| (c.has_quorum, c.len())) else {
            return Ok(greeting);
        };
        if greeting.send_abci && !has_quorum {
            let reason = ConnectionRejectReason::NoQuorumYet;
            if let Some(log) = log {
                log.record_rejection(peer, reason.as_str(), Some(peers));
            }
            return Err(reason);
        }
        if let Err(error) = verify_peer(peer) {
            if let Some(log) = log {
                log.record_verify_error(peer, &error);
            }
            return Err(ConnectionRejectReason::FailedToVerifyPeer);
        }
        let request_ms = greeting.send_abci.then(|| unix_millis(&utc_now()));
        // Snapshot distinct IPs with the decision. Release the registry before writing.
        let result = self
            .registry(|connections, policy| {
                connections
                    .acquire(peer, policy, request_ms, now)
                    .map_err(|reason| (reason, connections.len()))
            })
            .expect("registered listener");
        if let Err((reason, peers)) = result {
            if let Some(log) = log {
                match reason {
                    ConnectionRejectReason::PeerLimit(
                        PeerRejectReason::MaxPeersReached | PeerRejectReason::NotValidatorOrSentry,
                    ) => {
                        let label = format!("rejecting gossip stream because {reason}");
                        log.record_rejection(peer, &label, Some(peers));
                    }
                    ConnectionRejectReason::PeerLimit(PeerRejectReason::AbciStateRateLimited)
                    | ConnectionRejectReason::PeerAlreadyConnected => {
                        log.record_rejection(peer, reason.as_str(), None);
                    }
                    _ => {}
                }
            }
            return Err(reason);
        }
        Ok(greeting)
    }
}

/// Capacity counts distinct IPs. Each IP can hold two independent streams
/// (acquire 0x4fac710, release 0x4fb52e0).
#[derive(Clone, Debug)]
pub struct ConnectionRegistry {
    active: BTreeMap<Ipv4Addr, Vec<Instant>>,
    children: ChildConnections,
    reserved: BTreeSet<Ipv4Addr>,
    peer_limit: usize,
    #[cfg(unix)]
    reloader: Option<Box<GossipConfigReloader>>,
    abci_requests: Counter,
    has_quorum: bool,
    max_connection_age: Duration,
}

impl ConnectionRegistry {
    /// Use the registered #115 listener's one-day timer.
    pub fn for_gossip(has_quorum: bool) -> Self {
        Self::new(has_quorum, REGISTERED_CONNECTION_AGE)
    }

    /// Construct a registry with an explicit eviction interval for offline callers.
    pub fn new(has_quorum: bool, max_connection_age: Duration) -> Self {
        Self {
            active: BTreeMap::new(),
            children: ChildConnections::default(),
            reserved: BTreeSet::new(),
            peer_limit: GossipConfigInner::DEFAULT_GOSSIP_PEERS,
            #[cfg(unix)]
            reloader: None,
            abci_requests: Counter::for_abci_stream(),
            has_quorum,
            max_connection_age,
        }
    }

    /// Share this listener's child table with the RPC handler and status task.
    pub fn gossip_rpc(&self) -> GossipRpc {
        self.children.rpc()
    }

    /// Open the registered listener's hourly event log.
    pub fn gossip_connection_log(
        &self,
        home: &str,
        clock: impl FnMut() -> NaiveDateTime,
        draw: impl FnOnce() -> u32,
    ) -> GossipConnectionLog {
        self.children.log(home, clock, draw)
    }

    /// Update admission from a validated configuration. Existing connections
    /// are counted against the new reservation set on the next check.
    pub fn set_gossip_config(&mut self, config: &GossipConfigInner) {
        #[cfg(unix)]
        {
            self.reloader = None;
        }
        self.reserved = config.reserved_peer_ips.iter().copied().collect();
        self.peer_limit = config.effective_peer_limit();
    }

    /// Only the override branch at 0x5645ad7 enables the admission-time
    /// check at 0x5a62925.
    #[cfg(unix)]
    pub fn set_gossip_startup(&mut self, startup: GossipStartup) {
        match startup {
            GossipStartup::Fixed(config) => self.set_gossip_config(&config),
            GossipStartup::Override(tracker) => {
                self.set_gossip_config(tracker.current());
                self.reloader = Some(Box::new(tracker));
            }
        }
    }

    #[cfg(unix)]
    pub fn last_gossip_load_error(&self) -> Option<&NodeError> {
        self.reloader.as_ref()?.last_load_error()
    }

    /// 0x5a628d0, including the optional validator and sentry checks.
    /// Supply UTC milliseconds only for an ABCI state request. Capacity and
    /// eligibility failures return before charging the ten-minute counter.
    pub fn maybe_reject_peer_reason(
        &mut self,
        peer: Ipv4Addr,
        policy: GossipPeerPolicy<'_>,
        abci_request_ms: Option<u64>,
    ) -> Option<PeerRejectReason> {
        if !policy.allows(peer) {
            return Some(PeerRejectReason::NotValidatorOrSentry);
        }
        #[cfg(unix)]
        if let Some(tracker) = &mut self.reloader {
            if tracker.poll_override_at(utc_now()) {
                let config = tracker.current();
                self.reserved = config.reserved_peer_ips.iter().copied().collect();
                self.peer_limit = config.effective_peer_limit();
            }
        }
        if !self.reserved.contains(&peer) {
            let ordinary = self.active.keys().filter(|ip| !self.reserved.contains(*ip));
            if ordinary.take(self.peer_limit).count() >= self.peer_limit {
                return Some(PeerRejectReason::MaxPeersReached);
            }
        }
        if let Some(ms) = abci_request_ms {
            if self.abci_requests.exceeds(peer, 1, 1, ms) {
                return Some(PeerRejectReason::AbciStateRateLimited);
            }
        }
        None
    }

    pub fn set_quorum(&mut self, has_quorum: bool) {
        self.has_quorum = has_quorum;
    }

    fn acquire(
        &mut self,
        peer: Ipv4Addr,
        policy: GossipPeerPolicy<'_>,
        request_ms: Option<u64>,
        now: Instant,
    ) -> Result<(), ConnectionRejectReason> {
        if let Some(reason) = self.maybe_reject_peer_reason(peer, policy, request_ms) {
            return Err(ConnectionRejectReason::PeerLimit(reason));
        }
        if !self.children.acquire(peer) {
            return Err(ConnectionRejectReason::PeerAlreadyConnected);
        }
        self.active.entry(peer).or_default().push(now);
        Ok(())
    }

    /// Offline admission with a precomputed greeting and quorum requirement.
    /// Use GossipListener for the actual wire flag and state request budget.
    pub fn admit_connection(
        &mut self,
        peer: Ipv4Addr,
        greeting_received: bool,
        peer_verified: bool,
        check_elapsed: Duration,
        now: Instant,
    ) -> Result<(), ConnectionRejectReason> {
        if check_elapsed > Duration::from_secs_f64(CONNECTION_CHECKS_TIMEOUT_SECS) {
            return Err(ConnectionRejectReason::ChecksTimedOut);
        }
        if !greeting_received {
            return Err(ConnectionRejectReason::CouldNotReadGreeting);
        }
        if !self.has_quorum {
            return Err(ConnectionRejectReason::NoQuorumYet);
        }
        if !peer_verified {
            return Err(ConnectionRejectReason::FailedToVerifyPeer);
        }
        self.acquire(peer, GossipPeerPolicy::Any, None, now)
    }

    /// Evict connections whose age has reached `max_connection_age`, returning
    /// evicted peer IPs (`"max connection age reached"` -> `"dropping connection"`).
    pub fn evict_expired(&mut self, now: Instant) -> Vec<Ipv4Addr> {
        let mut expired = Vec::new();
        self.active.retain(|&ip, streams| {
            streams.retain(|&connected_at| {
                if now.saturating_duration_since(connected_at) >= self.max_connection_age {
                    self.children.release(ip);
                    expired.push(ip);
                    return false;
                }
                true
            });
            !streams.is_empty()
        });
        expired
    }

    /// Release one claim. With only the IP available the offline model
    /// releases the most recent stream first.
    pub fn disconnect(&mut self, peer: Ipv4Addr) -> bool {
        let Some(&started) = self.active.get(&peer).and_then(|streams| streams.last()) else {
            return false;
        };
        self.disconnect_stream(peer, started)
    }

    /// Release the stream admitted at `started` after logging its disconnect.
    /// A second stream from the same IP keeps its own expiry time.
    pub fn disconnect_stream(&mut self, peer: Ipv4Addr, started: Instant) -> bool {
        let Some(streams) = self.active.get_mut(&peer) else {
            return false;
        };
        let Some(index) = streams.iter().rposition(|&time| time == started) else {
            return false;
        };
        streams.remove(index);
        self.children.release(peer);
        if streams.is_empty() {
            self.active.remove(&peer);
        }
        true
    }

    pub fn is_connected(&self, peer: Ipv4Addr) -> bool {
        self.active.contains_key(&peer)
    }

    pub fn len(&self) -> usize {
        self.active.len()
    }

    pub fn is_empty(&self) -> bool {
        self.active.is_empty()
    }
}
