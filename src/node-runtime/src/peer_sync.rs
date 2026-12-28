//! Peer discovery, block synchronization, and storage/consensus integration hooks
//! matching node #115 `node/src/{connections,gossip_rpc,gossip_rpc_client,node}.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use bincode_fork::{ByteVec, decode_from_slice, standard};
use net_utils::{
    GossipRpcRequest, GossipRpcResponse, GossipStatus, PeerEntry, TcpClient, TcpListener,
};

use crate::error::NodeError;
use crate::gossip_config::GossipConfigInner;
use crate::gossip_rpc::GossipLimits;

/// Storage/ABCI integration hook for committing synchronized client blocks.
/// Ready to wire directly to `storage-abci` (`node115-db` / `abci`).
pub trait BlockSink {
    fn latest_height(&self) -> u64;
    fn apply_client_block(&mut self, height: u64, payload: Vec<u8>) -> Result<(), NodeError>;
}

/// Consensus integration hook for validating incoming block batches / quorum hashes.
/// Ready to wire directly to `consensus-staking` (`node115-consensus` / `node115-staking`).
pub trait ConsensusHook {
    fn verify_client_block_batch(&self, start_height: u64, blocks: &[ByteVec]) -> Result<(), NodeError>;
}

/// Default pass-through verifier for offline transport/runtime unit tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct AcceptAllConsensus;

impl ConsensusHook for AcceptAllConsensus {
    fn verify_client_block_batch(&self, _start_height: u64, _blocks: &[ByteVec]) -> Result<(), NodeError> {
        Ok(())
    }
}

/// In-memory `BlockSink` for deterministic offline sync tests.
#[derive(Clone, Debug, Default)]
pub struct MemoryBlockStore {
    blocks: BTreeMap<u64, Vec<u8>>,
    limits: Arc<GossipLimits>,
}

impl MemoryBlockStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_existing(&mut self, height: u64, payload: Vec<u8>) {
        self.blocks.insert(height, payload);
    }

    pub fn get_range(&self, start: u64, end: u64) -> Vec<ByteVec> {
        if start > end {
            return Vec::new();
        }
        self.blocks
            .range(start..=end)
            .map(|(_, v)| ByteVec(v.clone()))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
}

impl BlockSink for MemoryBlockStore {
    fn latest_height(&self) -> u64 {
        self.blocks.keys().next_back().copied().unwrap_or(0)
    }

    fn apply_client_block(&mut self, height: u64, payload: Vec<u8>) -> Result<(), NodeError> {
        self.blocks.insert(height, payload);
        Ok(())
    }
}

mod batch;
mod bootstrap;
mod candidates;
mod channel;
// The dependency-free #115 cursor is also used by the completed-frame decoder.
#[path = "../../node115-replay-completed-payload/src/conversion.rs"]
mod conversion;
mod execution;
mod inbox;
mod ips;
mod mempool;
mod nv;
mod publication;
mod reconnect;
mod replay;
mod session;
mod stake;
#[cfg(unix)]
mod worker;
pub use batch::{ClientBatchError, verify_client_batch};
pub use bootstrap::{BootstrapReply, NvReplay, ReplayOutcome, ReplaySpanExit};
pub use candidates::{CandidateFailure, NvStreamCandidates, shuffle_pop_peer};
pub use channel::{NvReadError, NvReceiver, NvSender};
pub use execution::{NvExecutionPublisher, NvExecutionSnapshot, NvExecutionUpdate, NvProposers};
pub use inbox::{ReplayInbox, ReplaySender};
pub use ips::{ComputedIps, FirewallDecision, PeerIpSource, PeerRules};
mod refresh;
pub use refresh::{PeerRefresh, PeerRefreshIo};
pub(crate) use mempool::Fixed;
pub use mempool::{BundleDecodeError, MempoolLog, MempoolTx, SignedAction, SignedActionBundle};
pub use nv::{ExecutionWait, NvExecution, NvStream, NvStreamError, NvStreamIo};
pub use publication::{ExecutionCandidates, ExecutionProjection, ExecutionPublication, ExecutionValue};
pub use reconnect::{NvDisconnect, NvForwardIo};
pub use replay::{
    AppliedBlock, ArchiveResponses, ConvertedBlock, ReplayBundle, ReplayDriver, ReplayInput,
    ReplayStep, ReplayWorker, ReplayWorkerError,
};
pub use session::{NvInput, NvInputError, NvSession, NvWireMessage};
pub use stake::NvStakeSnapshot;
#[cfg(unix)]
pub use worker::{NvPeerIo, NvWorkerExit};

/// Bounded loopback discovery table. The outbound NV stream search uses
/// `NvStreamCandidates`, which retains duplicate candidates across replies.
#[derive(Clone, Debug)]
pub struct PeerTable {
    root_peers: BTreeSet<Ipv4Addr>,
    reserved_peers: BTreeSet<Ipv4Addr>,
    discovered_peers: BTreeMap<Ipv4Addr, PeerEntry>,
    max_gossip_peers: usize,
    try_new_peers: bool,
}

impl PeerTable {
    pub fn from_config(cfg: &GossipConfigInner) -> Self {
        let mut discovered_peers = BTreeMap::new();
        for ip in cfg.root_ips() {
            discovered_peers.insert(
                ip,
                PeerEntry {
                    ip,
                    is_validator: true,
                    value: 0,
                },
            );
        }
        Self {
            root_peers: cfg.root_ips().collect(),
            reserved_peers: cfg.reserved_peer_ips.iter().copied().collect(),
            discovered_peers,
            // Loopback-table policy, not a #115 site: an absent count uses 8.
            max_gossip_peers: cfg
                .n_gossip_peers
                .unwrap_or(GossipConfigInner::DEFAULT_GOSSIP_PEERS),
            try_new_peers: cfg.try_new_peers,
        }
    }

    /// Admit newly discovered peers from a `GossipRpcResponse::Peers` message,
    /// respecting `try_new_peers`, `reserved_peer_ips`, and `max_gossip_peers`.
    pub fn merge_discovered(&mut self, entries: &[PeerEntry]) -> usize {
        let mut added = 0;
        // 0x2dd2a7b..0x2dd2b3d keeps the last wire row per address, in
        // octet order, before a capacity limit can affect which peers remain.
        let normalized: BTreeMap<_, _> = entries.iter().map(|&e| (e.ip, e)).collect();
        for entry in normalized.into_values() {
            if entry.ip.is_unspecified() {
                continue;
            }
            if let Some(existing) = self.discovered_peers.get_mut(&entry.ip) {
                // Refresh a known peer's row from the latest gossip reply
                // instead of keeping the first-seen validator flag/value
                // forever. Root peers keep their configured row.
                if !self.root_peers.contains(&entry.ip) {
                    *existing = entry;
                }
                continue;
            }
            let privileged =
                self.root_peers.contains(&entry.ip) || self.reserved_peers.contains(&entry.ip);
            if !privileged && (!self.try_new_peers || self.discovered_peers.len() >= self.max_gossip_peers) {
                continue;
            }
            self.discovered_peers.insert(entry.ip, entry);
            added += 1;
        }
        added
    }

    pub fn peers(&self) -> Vec<PeerEntry> {
        self.discovered_peers.values().copied().collect()
    }

    pub fn len(&self) -> usize {
        self.discovered_peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.discovered_peers.is_empty()
    }
}

/// Loopback adapter for opaque, consecutively numbered fixture blocks.
/// Use `gossip_rpc::GossipRpc` for structured #115 Client records.
pub fn serve_one_gossip_rpc(
    listener: &TcpListener,
    peers: &[PeerEntry],
    store: &MemoryBlockStore,
    status: Option<GossipStatus>,
) -> Result<GossipRpcRequest, NodeError> {
    let (mut stream, ip, req, _permit) = store.limits.receive(listener)?;
    let resp = match &req {
        GossipRpcRequest::Peers => GossipRpcResponse::Peers(peers.to_vec()),
        GossipRpcRequest::ClientBlocks {
            start_height,
            end_height,
        } => {
            let range = store.limits.range(
                ip, peers.iter().any(|peer| peer.ip == ip), *start_height, *end_height,
                || {
                    let (&first, _) = store.blocks.first_key_value()?;
                    Some((first.saturating_sub(1), store.latest_height()))
                },
            );
            GossipRpcResponse::ClientBlocks(range.map(|r| store.get_range(*r.start(), *r.end())))
        }
        GossipRpcRequest::Status => GossipRpcResponse::GossipStatus(status),
    };
    stream
        .send_bincode(resp)
        .map_err(|e| NodeError::GossipRpc(e.to_string()))?;
    Ok(req)
}

fn query(
    addr: SocketAddrV4,
    label: &str,
    request: GossipRpcRequest,
) -> Result<GossipRpcResponse, net_utils::TcpError> {
    let limit = request.response_limit();
    let mut client = TcpClient::new(SocketAddr::V4(addr), label)?;
    client.connect()?;
    let bytes = client.send_bincode_and_read_bytes(request, limit)?;
    decode_from_slice(&bytes, standard().with_limit_bytes(limit))
        .map(|(value, _)| value)
        .map_err(net_utils::TcpError::BincodeDecode)
}

/// Discover peers from a remote gossip RPC endpoint and merge them into `table`.
pub fn discover_peers_from(
    addr: SocketAddrV4,
    table: &mut PeerTable,
) -> Result<usize, NodeError> {
    query_peers(addr).map(|entries| table.merge_discovered(&entries))
}

/// Fetch a Peers reply before applying the receiver's selection policy.
pub fn query_peers(addr: SocketAddrV4) -> Result<Vec<PeerEntry>, NodeError> {
    let resp = query(addr, "gossip_rpc_peers", GossipRpcRequest::Peers)
        .map_err(|e| NodeError::GossipRpc(e.to_string()))?;
    match resp {
        GossipRpcResponse::Peers(entries) => Ok(entries),
        _ => Err(NodeError::GossipRpc("incorrect rpc response variant".into())),
    }
}

/// Query remote `GossipStatus` over gossip RPC (`node/src/local_abci_state.rs`).
pub fn query_gossip_status(addr: SocketAddrV4) -> Result<Option<GossipStatus>, NodeError> {
    let resp = query(addr, "gossip_rpc_status", GossipRpcRequest::Status)
        .map_err(|e| NodeError::GossipRpc(e.to_string()))?;
    match resp {
        GossipRpcResponse::GossipStatus(status) => Ok(status),
        _ => Err(NodeError::GossipRpc("incorrect rpc response variant".into())),
    }
}

/// Synchronize a consecutive loopback fixture batch. Native round ranges can
/// contain gaps and use `gossip_rpc::query_client_blocks` instead.
pub fn sync_client_blocks<S: BlockSink, C: ConsensusHook>(
    addr: SocketAddrV4,
    start_height: u64,
    end_height: u64,
    consensus: &C,
    sink: &mut S,
) -> Result<usize, NodeError> {
    let request = GossipRpcRequest::ClientBlocks { start_height, end_height };
    let resp = query(addr, "gossip_rpc_blocks", request)
        .map_err(|e| NodeError::QueryClientBlocks(e.to_string()))?;

    let blocks = match resp {
        GossipRpcResponse::ClientBlocks(Ok(blocks)) => blocks,
        GossipRpcResponse::ClientBlocks(Err(err)) => {
            return Err(NodeError::QueryClientBlocks(err.to_string()));
        }
        other => {
            return Err(NodeError::QueryClientBlocks(format!(
                "unexpected response to ClientBlocks: {other:?}"
            )));
        }
    };

    if end_height.checked_sub(start_height).and_then(|span| span.checked_add(1))
        != Some(blocks.len() as u64)
    {
        return Err(NodeError::QueryClientBlocks("incomplete loopback batch".into()));
    }
    consensus.verify_client_block_batch(start_height, &blocks)?;
    let count = blocks.len();
    for (offset, block) in blocks.into_iter().enumerate() {
        sink.apply_client_block(start_height + offset as u64, block.0)?;
    }
    Ok(count)
}
