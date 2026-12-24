//! Node #115 gossip RPC listener, request dispatch and round-indexed block cache.
//! See RE-012-node115-gossip-rpc-dispatch. Decoded clients are unverified.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, RwLock};

use bincode_fork::{
    AllowedEnumVariants, Decode, DecodeError, DecoderImpl, IntegerType, SliceReader, encode_to_vec,
    standard,
    wire_compat::{u32_varint::ReadError as U32Error, u64_reader_state::Error as U64Error},
};
use net_utils::{
    ClientBlocksError, FramedTcpStream, GossipRpcRequest, GossipRpcResponse, GossipStatus,
    IpSemaphore, IpSemaphorePermit, PeerEntry, TcpListener,
};
use node115_base::bucket_guard::BucketGuard;
use node115_base::time::{unix_millis, utc_now};
pub use node115_client_block_success as wire;
use node115_replay_wire_encoder::encode_client_blocks;
use wire::{Client, Parent, replay_parent_projection, replay_retained_parent_link};

use crate::NodeError;

mod child;
pub(crate) use child::ChildConnections;
pub use child::{
    ChildPeerChecks, ChildPeerReport, ChildPeerStatuses, GossipConnectionLog, PeerConnectionStatus,
};

pub const MAX_CLIENT_BLOCK_ROUNDS: u64 = 100;
pub const CLIENT_BLOCK_CACHE_LIMIT: usize = 150_000;
/// Maximum size of a gossip RPC request, before and after decompression.
pub const REQUEST_LIMIT: u64 = 1_000;

fn now_ms() -> u64 {
    unix_millis(&utc_now())
}

#[derive(Clone, Debug, Default)]
struct Usage {
    amount: u64,
    requests: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct Counter {
    window: BucketGuard,
    usage: HashMap<Ipv4Addr, Usage>,
    exempt: fn(IpAddr) -> bool,
}

impl Default for Counter {
    fn default() -> Self {
        Self {
            // 0x4784424..0x4784482, both constructors supply 60 seconds.
            window: BucketGuard {
                bucket_millis: 60_000,
                last_bucket: 0x757b12c00 / 60_000,
            },
            usage: HashMap::new(),
            exempt: |ip| matches!(ip, IpAddr::V4(v4) if v4.is_private()),
        }
    }
}

impl Counter {
    // Both abci_stream constructors install the same private-IP predicate
    // as gossip RPC, with a separate 600-second UTC bucket (0x2ad5acd).
    pub(crate) fn for_abci_stream() -> Self {
        Self {
            window: BucketGuard {
                bucket_millis: 600_000,
                last_bucket: 0x757b12c00 / 600_000,
            },
            ..Self::default()
        }
    }

    pub(crate) fn exceeds(&mut self, ip: Ipv4Addr, amount: u64, budget: u64, millis: u64) -> bool {
        if self.window.guard(millis) {
            self.usage.clear();
        }
        if (self.exempt)(IpAddr::V4(ip)) {
            return false;
        }
        // 0x59db4c3 and 0x59db554 charge before the strict comparison.
        let row = self.usage.entry(ip).or_default();
        row.amount = row.amount.saturating_add(amount);
        row.requests = row.requests.saturating_add(1);
        row.amount > budget
    }
}

#[derive(Debug)]
pub struct GossipLimits {
    ordinary: IpSemaphore,
    reserved: IpSemaphore,
    reserved_parent: Option<Ipv4Addr>,
    requests: Mutex<Counter>,
    blocks: Mutex<Counter>,
}

impl Default for GossipLimits {
    fn default() -> Self {
        // 0x5a5e384..0x5a5e3cc. Each pool has its own global and per-IP limits.
        Self {
            ordinary: IpSemaphore::new("gossip_rpc", 16, 2),
            reserved: IpSemaphore::new("gossip_rpc_reserved_parent", 2, 2),
            reserved_parent: None,
            requests: Mutex::default(),
            blocks: Mutex::default(),
        }
    }
}

impl GossipLimits {
    fn try_permit(&self, ip: Ipv4Addr) -> Result<IpSemaphorePermit, NodeError> {
        let pool = if self.reserved_parent == Some(ip) {
            &self.reserved
        } else {
            &self.ordinary
        };
        pool.try_acquire(ip.into()).map_err(|_| NodeError::PeerFull)
    }

    /// Charge before taking a slot. Keep the permit for the whole RPC exchange.
    pub fn admit_connection(&self, ip: Ipv4Addr) -> Result<IpSemaphorePermit, NodeError> {
        // The outer counter drops the stream before decoding any request.
        if self
            .requests
            .lock()
            .unwrap()
            .exceeds(ip, 1, 1_000, now_ms())
        {
            return Err(NodeError::PeerRateLimit);
        }
        self.try_permit(ip)
    }

    pub(crate) fn receive(
        &self,
        listener: &TcpListener,
    ) -> Result<
        (
            FramedTcpStream,
            Ipv4Addr,
            GossipRpcRequest,
            IpSemaphorePermit,
        ),
        NodeError,
    > {
        let (mut stream, addr) = listener.accept().map_err(rpc_error)?;
        let IpAddr::V4(ip) = addr.ip() else {
            return Err(rpc_error("gossip rpc requires IPv4"));
        };
        let permit = self.admit_connection(ip)?;
        let request = stream
            .recv_limited_bincode(REQUEST_LIMIT)
            .map_err(rpc_error)?;
        Ok((stream, ip, request, permit))
    }

    fn admit(
        &self,
        ip: Ipv4Addr,
        known_peer: bool,
        start_round: u64,
        end_round: u64,
        millis: u64,
    ) -> Result<(), ClientBlocksError> {
        if !known_peer && ip != Ipv4Addr::LOCALHOST && !ip.is_private() {
            return Err(ClientBlocksError::PeerOnlyRequest);
        }
        let span = end_round
            .checked_sub(start_round)
            .ok_or(ClientBlocksError::InvalidRange {
                start_round,
                end_round,
            })?;
        if span >= MAX_CLIENT_BLOCK_ROUNDS {
            return Err(ClientBlocksError::RangeTooLarge);
        }
        if self
            .blocks
            .lock()
            .unwrap()
            .exceeds(ip, span + 1, 10_000, millis)
        {
            return Err(ClientBlocksError::RateLimited);
        }
        Ok(())
    }

    /// Charge an admissible inclusive span before consulting the retained bounds.
    /// The bounds are the first parent round and the last available round.
    pub fn range(
        &self,
        ip: Ipv4Addr,
        known_peer: bool,
        start_round: u64,
        end_round: u64,
        bounds: impl FnOnce() -> Option<(u64, u64)>,
    ) -> Result<RangeInclusive<u64>, ClientBlocksError> {
        self.admit(ip, known_peer, start_round, end_round, now_ms())?;
        // Both the tree and ring branches join here, after the counter update.
        let (first_parent_round, max_round) = bounds().ok_or(ClientBlocksError::NoClientBlocks)?;
        if start_round <= first_parent_round {
            return Err(ClientBlocksError::RoundTooSmall {
                start_round,
                first_parent_round,
            });
        }
        if end_round > max_round {
            return Err(ClientBlocksError::RoundTooLarge {
                end_round,
                max_round,
            });
        }
        Ok(start_round..=end_round)
    }
}

fn rpc_error(error: impl std::fmt::Display) -> NodeError {
    NodeError::GossipRpc(error.to_string())
}

/// One snapshot of the server's peer set, status and retained clients. Calls
/// share the listener and block counters, even across changes to the cache.
#[derive(Debug, Default)]
pub struct GossipRpc {
    limits: GossipLimits,
    peers: Arc<RwLock<ChildPeerStatuses>>,
    status: Option<GossipStatus>,
    clients: BTreeMap<u64, Client>,
}

impl GossipRpc {
    /// Routing to the reserved pool does not bypass peer or rate checks.
    pub fn set_reserved_parent(&mut self, ip: Option<Ipv4Addr>) {
        self.limits.reserved_parent = ip;
    }

    /// Supply an offline snapshot to a standalone server. For the live view,
    /// construct the server with ConnectionRegistry::gossip_rpc instead.
    pub fn replace_peers(&self, entries: impl IntoIterator<Item = PeerEntry>) {
        let next = entries.into_iter().collect();
        *self.peers.write().unwrap() = next;
    }

    /// 0x5a5dbe9 and 0x5a61f08 take the same snapshot under a shared lock.
    pub fn child_peers(&self) -> ChildPeerStatuses {
        self.peers.read().unwrap().clone()
    }

    pub fn set_status(&mut self, status: Option<GossipStatus>) {
        self.status = status;
    }

    /// 0x5a5d5a0. A timeout can advance the round past the linked QC.
    /// A discontinuity invalidates the old cache before inserting the new row.
    pub fn retain_client(&mut self, client: Client) {
        let parent = &client.block.header.parent;
        let predecessor = replay_retained_parent_link(parent).identity;
        let round = replay_parent_projection(parent).successor;
        // Re-retaining a row already cached under this round with the same
        // predecessor is a duplicate delivery, not a discontinuity: replace
        // it in place instead of discarding every other retained round.
        let duplicate = self.clients.get(&round).is_some_and(|existing| {
            replay_retained_parent_link(&existing.block.header.parent).identity == predecessor
        });
        if !duplicate
            && let Some((&last, _)) = self.clients.last_key_value()
            && last != predecessor
        {
            self.clients.clear();
        }
        self.clients.insert(round, client);
        while self.clients.len() > CLIENT_BLOCK_CACHE_LIMIT {
            self.clients
                .pop_first()
                .expect("client block cache non-empty above limit");
        }
    }

    /// Number of retained client blocks currently in the cache.
    pub fn retained_client_len(&self) -> usize {
        self.clients.len()
    }

    /// Sorted round keys currently retained in the cache.
    pub fn retained_client_rounds(&self) -> Vec<u64> {
        self.clients.keys().copied().collect()
    }

    pub fn cached_rounds(&self) -> Option<(u64, u64)> {
        let (_, first) = self.clients.first_key_value()?;
        let (&last, _) = self.clients.last_key_value()?;
        Some((
            replay_retained_parent_link(&first.block.header.parent).identity,
            last,
        ))
    }

    /// Handle a decoded request after listener admission. The result is a
    /// bincode response body, before framing or compression.
    pub fn respond(&self, ip: Ipv4Addr, request: &GossipRpcRequest) -> Result<Vec<u8>, NodeError> {
        let response = match *request {
            GossipRpcRequest::Peers => GossipRpcResponse::Peers(self.child_peers().wire()),
            GossipRpcRequest::Status => GossipRpcResponse::GossipStatus(self.status),
            GossipRpcRequest::ClientBlocks {
                start_height,
                end_height,
            } => {
                let known = self.peers.read().unwrap().get(ip).is_some();
                match self
                    .limits
                    .range(ip, known, start_height, end_height, || self.cached_rounds())
                {
                    Err(err) => GossipRpcResponse::ClientBlocks(Err(err)),
                    Ok(range) => {
                        let clients: Vec<_> =
                            self.clients.range(range).map(|(_, row)| row).collect();
                        return encode_client_blocks(&clients)
                            .map_err(|err| rpc_error(format!("client block encoding: {err:?}")));
                    }
                }
            }
        };
        encode_to_vec(response, standard()).map_err(rpc_error)
    }

    pub fn serve_one(&self, listener: &TcpListener) -> Result<GossipRpcRequest, NodeError> {
        let (mut stream, ip, request, _permit) = self.limits.receive(listener)?;
        let body = self.respond(ip, &request)?;
        stream.send_bytes(&body, None, None).map_err(rpc_error)?;
        Ok(request)
    }
}

/// Decode the nested result without treating Client as a length-prefixed blob.
/// The two outer discriminants count against the child decoder's budget.
/// Certificate votes are returned in signer order with the last vote per signer.
pub fn decode_client_blocks(
    body: &[u8],
    limit: u64,
) -> Result<Result<Vec<Client>, ClientBlocksError>, NodeError> {
    decode_block_reply(body, limit)?.ok_or_else(|| rpc_error("expected client blocks response"))
}

fn decode_block_reply(
    body: &[u8],
    limit: u64,
) -> Result<Option<Result<Vec<Client>, ClientBlocksError>>, NodeError> {
    let config = standard().with_limit_bytes(limit);
    let mut decoder = DecoderImpl::new(SliceReader::new(body), config);
    if decoder.read_u32().map_err(rpc_error)? != 0 {
        // Distinguish a valid Peers or GossipStatus reply from malformed data.
        bincode_fork::decode_from_slice::<GossipRpcResponse>(body, config).map_err(rpc_error)?;
        return Ok(None);
    }
    match decoder.read_u32().map_err(rpc_error)? {
        0 => wire::decode_payload_prefix_metered(
            decoder.reader().remaining(),
            Some(limit),
            decoder.bytes_read(),
        )
        .result
        .map(|mut clients| {
            // Preserve the original wire charges before projecting the native maps.
            for client in &mut clients {
                normalize_block(&mut client.block);
            }
            Ok(clients)
        })
        .map_err(client_payload_error),
        1 => ClientBlocksError::decode(&mut decoder)
            .map(Err)
            .map_err(rpc_error),
        // #115 0x5aaca30 references the concrete Result name at 0x93c428.
        // This is a codec error, distinct from a decoded server rejection.
        found => Err(rpc_error(DecodeError::UnexpectedVariant {
            type_name: concat!(
                "core::result::Result<alloc::vec::Vec<node::consensus::verified::",
                "Unverified<node::consensus::client_block::ClientBlock>>, ",
                "node::nv_stream::ClientBlocksError>"
            ),
            allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
            found,
        })),
    }
    .map(Some)
}

// #115 0x4de6470 and 0x4dbf950 sort stably on the 20-byte address.
// Both compactors replace the retained row, including all its payload fields.
fn normalize_votes<T>(rows: &mut Vec<T>, signer: impl Fn(&T) -> [u8; 20]) {
    rows.sort_by_key(&signer);
    rows.dedup_by(|later, kept| {
        if signer(later) != signer(kept) {
            return false;
        }
        std::mem::swap(kept, later);
        true
    });
}

fn normalize_quorum(qc: &mut wire::QuorumCertificate) {
    normalize_votes(&mut qc.votes, |row| row.signer);
}

/// Vote maps of one block. #115 0x4fb7760 builds them for both the ClientBlocks
/// reply reader and the live stream reader 0x4eff5f0.
pub(crate) fn normalize_block(block: &mut wire::Block) {
    normalize_parent(&mut block.header.parent);
    if let Some(proof) = &mut block.commit_proof {
        normalize_parent(&mut proof.header.parent);
        normalize_quorum(&mut proof.quorum_certificate);
    }
}

fn normalize_parent(parent: &mut Parent) {
    match parent {
        Parent::QuorumCertificate(qc) => normalize_quorum(qc),
        Parent::Timeout {
            certificate,
            quorum_certificate,
        } => {
            normalize_quorum(&mut certificate.quorum_certificate);
            normalize_votes(&mut certificate.votes, |row| row.signer);
            if let Some(qc) = quorum_certificate {
                normalize_quorum(qc);
            }
        }
    }
}

// The count reader at 0x5824f3c and the parent tag at 0x59d5f80 propagate
// scalar errors before any variant check. The latter names BlockParent.
fn client_payload_error(error: wire::Error) -> NodeError {
    let fallback = || rpc_error(format!("client block decoding: {error:?}"));
    rpc_error(match error {
        wire::Error::InvalidParentTag(found) => DecodeError::UnexpectedVariant {
            type_name: "BlockParent",
            allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
            found,
        },
        wire::Error::U64(U64Error::Limit) | wire::Error::U32(U32Error::Limit) => {
            DecodeError::LimitExceeded
        }
        wire::Error::U64(U64Error::UnexpectedEnd { additional })
        | wire::Error::U32(U32Error::UnexpectedEnd { additional }) => DecodeError::UnexpectedEnd {
            additional: additional as usize,
        },
        wire::Error::U32(U32Error::Invalid { found_raw }) => {
            let Some(found) = IntegerType::from_raw(found_raw) else {
                return fallback();
            };
            DecodeError::InvalidIntegerType {
                expected: IntegerType::U32,
                found,
            }
        }
        wire::Error::U64(U64Error::Invalid {
            expected_raw,
            found_raw,
        }) => {
            let Some(expected) = IntegerType::from_raw(expected_raw) else {
                return fallback();
            };
            let Some(found) = IntegerType::from_raw(found_raw) else {
                return fallback();
            };
            DecodeError::InvalidIntegerType { expected, found }
        }
        _ => return fallback(),
    })
}

mod query;
pub use query::{query_bootstrap_blocks, query_bootstrap_blocks_with, query_client_blocks};
mod verify;
pub use verify::verify_peer;

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 600_000 * 60_000;

    #[test]
    fn listener_and_handler_use_independent_saturating_minute_totals() {
        let mut counter = Counter::default();
        assert_eq!(counter.window.last_bucket, 525_600);
        let local = Ipv4Addr::LOCALHOST;
        assert!(!counter.exceeds(local, 1_000, 1_000, T + 59_999));
        assert!(counter.exceeds(local, 1, 1_000, T - 1));
        assert_eq!(counter.usage[&local].amount, 1_001);
        assert!(!counter.exceeds(Ipv4Addr::UNSPECIFIED, 1, 1_000, T));
        let usage = counter.usage.get_mut(&local).unwrap();
        usage.requests = u64::MAX;
        assert!(counter.exceeds(local, u64::MAX, 1_000, T));
        assert_eq!(counter.usage[&local].amount, u64::MAX);
        assert_eq!(counter.usage[&local].requests, u64::MAX);
        assert!(!counter.exceeds(local, 1, 1_000, T + 60_000));
        assert_eq!(counter.usage.len(), 1);
        assert_eq!(counter.usage[&local].amount, 1);

        let rpc = GossipRpc::default();
        let limits = &rpc.limits;
        let other = Ipv4Addr::new(127, 0, 0, 2);
        assert_eq!(
            limits.admit(other, false, 2, 1, T),
            Err(ClientBlocksError::PeerOnlyRequest)
        );
        assert!(limits.admit(other, true, 1, 100, T).is_ok());
        // Invalid and oversize ranges do not debit. Bounds errors do.
        assert!(limits.admit(local, false, 1, 0, T).is_err());
        assert!(limits.admit(local, false, 0, 100, T).is_err());
        for _ in 0..100 {
            limits.admit(local, false, 1, 100, T).unwrap();
        }
        assert_eq!(
            limits.admit(local, false, 1, 1, T),
            Err(ClientBlocksError::RateLimited)
        );
        assert!(limits.requests.lock().unwrap().usage.is_empty());
        limits.admit(local, false, 1, 1, T + 60_000).unwrap();
        limits.blocks.lock().unwrap().window.last_bucket = u64::MAX;
        assert_eq!(
            limits.range(local, false, 1, 100, || None),
            Err(ClientBlocksError::NoClientBlocks)
        );
        assert_eq!(limits.blocks.lock().unwrap().usage[&local].amount, 101);
        limits
            .blocks
            .lock()
            .unwrap()
            .usage
            .get_mut(&local)
            .unwrap()
            .amount = 10_000;
        let request = GossipRpcRequest::ClientBlocks {
            start_height: 1,
            end_height: 1,
        };
        assert_eq!(rpc.respond(local, &request).unwrap(), [0, 1, 3]);
    }

    #[test]
    fn both_counters_exempt_only_private_ipv4() {
        let mut c = Counter::default();
        for (addr, exempt) in [
            ("9.255.255.255", false),
            ("10.255.255.255", true),
            ("172.15.255.255", false),
            ("172.16.0.0", true),
            ("172.31.255.255", true),
            ("172.32.0.0", false),
            ("192.168.0.0", true),
            ("192.169.0.0", false),
            ("127.0.0.1", false),
            ("::ffff:10.0.0.1", false),
        ] {
            let ip = addr.parse().unwrap();
            assert_eq!((c.exempt)(ip), exempt, "{addr}");
            if let IpAddr::V4(v4) = ip {
                assert_eq!(c.exceeds(v4, 1, 0, T), !exempt);
                assert_eq!(c.usage.contains_key(&v4), !exempt);
            }
        }
    }

    #[test]
    fn reserved_parent_has_a_separate_pool_but_still_needs_peer_admission() {
        let mut rpc = GossipRpc::default();
        let parent = Ipv4Addr::new(192, 0, 2, 77);
        rpc.set_reserved_parent(Some(parent));
        let limits = &rpc.limits;
        let mut active = Vec::new();
        for octet in 1..=8 {
            let ip = Ipv4Addr::new(10, 0, 0, octet);
            active.push(limits.try_permit(ip).unwrap());
            active.push(limits.try_permit(ip).unwrap());
            assert_eq!(limits.try_permit(ip).unwrap_err(), NodeError::PeerFull);
        }
        assert_eq!(
            limits.try_permit(Ipv4Addr::LOCALHOST).unwrap_err(),
            NodeError::PeerFull
        );
        let first = limits.try_permit(parent).unwrap();
        let _second = limits.try_permit(parent).unwrap();
        assert_eq!(limits.try_permit(parent).unwrap_err(), NodeError::PeerFull);
        drop(first);
        assert!(limits.try_permit(parent).is_ok());
        assert_eq!(
            limits.admit(parent, false, 1, 1, T),
            Err(ClientBlocksError::PeerOnlyRequest)
        );
        drop(active);
        assert_eq!(limits.ordinary.global_available(), 16);
    }

    #[test]
    fn listener_charges_before_acquisition_and_refunds_permits_on_decode_error() {
        use std::io::Write;
        use std::net::{SocketAddr, TcpStream};
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut rpc = GossipRpc::default();
        rpc.set_reserved_parent(Some(Ipv4Addr::LOCALHOST));
        let limits = &rpc.limits;
        limits.requests.lock().unwrap().window.last_bucket = u64::MAX;
        let first = limits.try_permit(Ipv4Addr::LOCALHOST).unwrap();
        let _second = limits.try_permit(Ipv4Addr::LOCALHOST).unwrap();
        let socket = TcpStream::connect(addr).unwrap();
        drop(socket);
        assert_eq!(rpc.serve_one(&listener).unwrap_err(), NodeError::PeerFull);
        drop(first);
        let mut socket = TcpStream::connect(addr).unwrap();
        socket.write_all(&[0, 0, 0, 1, 0, 3]).unwrap();
        drop(socket);
        assert!(matches!(
            rpc.serve_one(&listener),
            Err(NodeError::GossipRpc(_))
        ));
        assert_eq!(limits.reserved.global_available(), 1);
        let mut counter = limits.requests.lock().unwrap();
        let row = counter.usage.get_mut(&Ipv4Addr::LOCALHOST).unwrap();
        assert_eq!(row.amount, 2);
        row.amount = 1_000;
        drop(counter);
        drop(TcpStream::connect(addr).unwrap());
        assert_eq!(
            rpc.serve_one(&listener).unwrap_err(),
            NodeError::PeerRateLimit
        );
        assert_eq!(limits.reserved.global_available(), 1);
    }
}
