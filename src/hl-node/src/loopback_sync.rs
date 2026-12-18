//! Block synchronization between offline nodes in separate processes.
//!
//! Only loopback addresses are accepted. The ports, framing and messages are
//! those of #115 (`GossipRpc` on 4002, `AbciStream` on 3999), but the blocks
//! and the greeting contents are this engine's own. It does not speak to a
//! #115 node.
//!
//! A peer first states its height and state root. Its blocks are kept only if
//! replaying them gives that root. The replay runs beside the engine in use,
//! which changes only after the new checkpoint is stored.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

use bincode_fork::{ByteVec, encode_to_vec, standard};
use net_utils::{
    AbciStreamGreeting, ClientBlocksError, FramedTcpStream, GossipRpcRequest, GossipRpcResponse,
    GossipStatus, GreetingHash, Hardfork, IpSemaphore,
};
use node_runtime::gossip_rpc::{GossipLimits, REQUEST_LIMIT};
use node_runtime::node_port::NodePort;
use node_runtime::peer_sync::{BlockSink, ConsensusHook};

use crate::engine::{MAX_CHECKPOINT_BYTES, NodeEngine, StrictConsensusHook, format_hex_32};
use crate::peer_loopback::block_ranges;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Longest silence accepted from either side of a connection.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 16;
/// Requests and greetings are fixed records far below this size.
const SMALL_MESSAGE: u64 = 4096;

type SharedEngine = Arc<RwLock<NodeEngine>>;

/// Parse a comma-separated list. Any address outside 127.0.0.0/8 is refused.
pub fn parse_loopback_ips(text: &str) -> Result<Vec<Ipv4Addr>, String> {
    text.split(',')
        .map(|part| match part.trim().parse::<Ipv4Addr>() {
            Ok(ip) if ip.is_loopback() => Ok(ip),
            _ => Err(format!("{part:?} is not an IPv4 loopback address")),
        })
        .collect()
}

fn framed(stream: TcpStream, limit: u64) -> std::io::Result<FramedTcpStream> {
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    FramedTcpStream::new(stream, limit, limit)
}

fn greeting(engine: &NodeEngine) -> AbciStreamGreeting {
    let root = engine.abci_state_root();
    AbciStreamGreeting::Kind0 {
        blob: ByteVec(root.to_vec()),
        height: engine.latest_height(),
        hash: Box::new(GreetingHash::Signatures {
            first: root,
            left: Vec::new(),
            right: Vec::new(),
            last: root,
        }),
    }
}

fn blocks_in_range(
    engine: &NodeEngine,
    limits: &GossipLimits,
    ip: Ipv4Addr,
    start_round: u64,
    end_round: u64,
) -> Result<Vec<ByteVec>, ClientBlocksError> {
    let blocks = engine.applied_blocks();
    // This engine retains local heights, not native Client records. A connection
    // does not establish membership. Only the runtime's address exceptions apply.
    limits.range(ip, false, start_round, end_round, || {
        Some((
            blocks.first()?.height.saturating_sub(1),
            blocks.last()?.height,
        ))
    })?;
    let first = &blocks[0];
    let span = end_round - start_round;
    // The engine accepts consecutive heights only.
    let from = (start_round - first.height) as usize;
    Ok(blocks[from..=from + span as usize]
        .iter()
        .map(|block| ByteVec(encode_to_vec(block, standard()).expect("applied block encodes")))
        .collect())
}

fn answer_rpc(
    mut stream: FramedTcpStream,
    engine: &SharedEngine,
    limits: &GossipLimits,
    ip: Ipv4Addr,
) -> Result<(), String> {
    let request: GossipRpcRequest = stream
        .recv_limited_bincode(REQUEST_LIMIT)
        .map_err(|e| e.to_string())?;
    let reply = {
        let engine = engine.read().unwrap();
        match request {
            GossipRpcRequest::Peers => GossipRpcResponse::Peers(Vec::new()),
            GossipRpcRequest::Status => GossipRpcResponse::GossipStatus(Some(GossipStatus {
                hardfork_height: 0,
                latest_height: engine.latest_height(),
                hardfork: Hardfork { version: 115, round: engine.latest_round() },
                latest_consensus_round: Some(engine.latest_round()),
            })),
            GossipRpcRequest::ClientBlocks {
                start_height,
                end_height,
            } => GossipRpcResponse::ClientBlocks(blocks_in_range(
                &engine,
                limits,
                ip,
                start_height,
                end_height,
            )),
        }
    };
    stream.send_bincode(reply).map_err(|e| e.to_string())
}

fn answer_greeting(mut stream: FramedTcpStream, engine: &SharedEngine) -> Result<(), String> {
    let _peer: AbciStreamGreeting =
        stream.recv_limited_bincode(SMALL_MESSAGE).map_err(|e| e.to_string())?;
    let reply = greeting(&engine.read().unwrap());
    stream.send_bincode(reply).map_err(|e| e.to_string())
}

/// Serve this node's blocks and state root on the #115 ports of `ip`.
pub fn serve(ip: Ipv4Addr, engine: &SharedEngine) -> Result<(), String> {
    if !ip.is_loopback() {
        return Err(format!("{ip} is not an IPv4 loopback address"));
    }
    for port in [NodePort::GossipRpc, NodePort::AbciStream] {
        let addr = SocketAddrV4::new(ip, port.port());
        let listener =
            TcpListener::bind(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?;
        let engine = Arc::clone(engine);
        let rpc = (port == NodePort::GossipRpc).then(|| Arc::new(GossipLimits::default()));
        let slots = IpSemaphore::new("loopback_sync", MAX_CONNECTIONS, MAX_CONNECTIONS);
        thread::spawn(move || {
            loop {
                let Ok((stream, from)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                };
                let SocketAddr::V4(remote) = from else {
                    continue;
                };
                let peer = *remote.ip();
                let permit = match &rpc {
                    Some(limits) => limits.admit_connection(peer).ok(),
                    None => slots.try_acquire(from.ip()).ok(),
                };
                let Some(permit) = permit else { continue };
                let engine = Arc::clone(&engine);
                let rpc = rpc.clone();
                let _ = thread::Builder::new().spawn(move || {
                    let _permit = permit;
                    if let Some(limits) = rpc {
                        framed(stream, REQUEST_LIMIT)
                            .map_err(|e| e.to_string())
                            .and_then(|s| answer_rpc(s, &engine, &limits, peer))
                    } else {
                        framed(stream, SMALL_MESSAGE)
                            .map_err(|e| e.to_string())
                            .and_then(|s| answer_greeting(s, &engine))
                    }
                });
            }
        });
    }
    Ok(())
}

fn dial(ip: Ipv4Addr, port: NodePort, limit: u64) -> Result<FramedTcpStream, String> {
    let addr = SocketAddr::from((ip, port.port()));
    TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)
        .and_then(|stream| framed(stream, limit))
        .map_err(|e| format!("cannot connect: {e}"))
}

/// Height and state root stated by a peer.
type Claim = (u64, [u8; 32]);

fn query_claim(ip: Ipv4Addr, own: AbciStreamGreeting) -> Result<Claim, String> {
    let mut stream = dial(ip, NodePort::AbciStream, SMALL_MESSAGE)?;
    stream.send_bincode(own).map_err(|e| e.to_string())?;
    match stream.recv_limited_bincode(SMALL_MESSAGE).map_err(|e| e.to_string())? {
        AbciStreamGreeting::Kind0 { blob, height, .. } => {
            let root = blob.0.try_into().map_err(|_| "greeting has no state root")?;
            Ok((height, root))
        }
        _ => Err("unexpected greeting".into()),
    }
}

/// Fetch `own + 1..=target`. A node cannot checkpoint more than
/// `MAX_CHECKPOINT_BYTES`, which also bounds what a peer can make it hold.
fn fetch_blocks(ip: Ipv4Addr, own: u64, target: u64) -> Result<Vec<ByteVec>, String> {
    let mut blocks = Vec::new();
    let mut bytes = 0;
    for (start_height, end_height) in block_ranges(own, target) {
        let request = GossipRpcRequest::ClientBlocks { start_height, end_height };
        let limit = request.response_limit().min(MAX_CHECKPOINT_BYTES);
        let mut stream = dial(ip, NodePort::GossipRpc, limit)?;
        stream.send_bincode(request).map_err(|e| e.to_string())?;
        let batch = match stream.recv_limited_bincode(limit).map_err(|e| e.to_string())? {
            GossipRpcResponse::ClientBlocks(reply) => reply.map_err(|e| e.to_string())?,
            _ => return Err("unexpected reply to ClientBlocks".into()),
        };
        if batch.len() as u64 != end_height - start_height + 1 {
            return Err("incomplete block range".into());
        }
        StrictConsensusHook
            .verify_client_block_batch(start_height, &batch)
            .map_err(|e| e.to_string())?;
        bytes += batch.iter().map(|block| block.0.len() as u64).sum::<u64>();
        if bytes > MAX_CHECKPOINT_BYTES {
            return Err(format!("blocks exceed the checkpoint limit of {MAX_CHECKPOINT_BYTES} bytes"));
        }
        blocks.extend(batch);
    }
    Ok(blocks)
}

/// Replay `blocks` beside the running engine and store the result.
fn replay(mut next: NodeEngine, blocks: Vec<ByteVec>, root: [u8; 32]) -> Result<NodeEngine, Refusal> {
    for block in blocks {
        let height = next.latest_height() + 1;
        next.apply_client_block(height, block.0).map_err(|e| Refusal::Blocks(e.to_string()))?;
    }
    if next.abci_state_root() != root {
        return Err(Refusal::Blocks(format!(
            "blocks give state root {}, not the stated {}",
            next.abci_state_root_hex(),
            format_hex_32(&root)
        )));
    }
    next.persist_checkpoint().map_err(|e| Refusal::Storage(e.to_string()))?;
    Ok(next)
}

enum Refusal {
    Blocks(String),
    Storage(String),
}

/// Follows a fixed set of loopback peers.
pub struct Follower {
    engine: SharedEngine,
    peers: Vec<Ipv4Addr>,
    /// Last state reported for each peer, so that only changes are printed.
    reported: BTreeMap<Ipv4Addr, String>,
    /// Last claim refused for each peer. Its blocks are not fetched again.
    refused: BTreeMap<Ipv4Addr, (Claim, String)>,
}

impl Follower {
    /// `engine` must be at its last checkpoint, and only this may change it.
    pub fn new(engine: SharedEngine, peers: Vec<Ipv4Addr>) -> Self {
        Self { engine, peers, reported: BTreeMap::new(), refused: BTreeMap::new() }
    }

    /// Ask every peer once. Failures are reported and retried on the next call.
    /// An error means that the live store could not follow a stored checkpoint.
    pub fn poll(&mut self) -> Result<(), String> {
        for ip in self.peers.clone() {
            let state = self.sync_from(ip)?;
            if self.reported.get(&ip) != Some(&state) {
                println!("loopback peer {ip}: {state}");
                self.reported.insert(ip, state);
            }
        }
        Ok(())
    }

    fn sync_from(&mut self, ip: Ipv4Addr) -> Result<String, String> {
        let (own_height, own_root, own_greeting) = {
            let engine = self.engine.read().unwrap();
            (engine.latest_height(), engine.abci_state_root(), greeting(&engine))
        };
        let claim = match query_claim(ip, own_greeting) {
            Ok(claim) => claim,
            Err(error) => return Ok(format!("unavailable: {error}")),
        };
        let (height, root) = claim;
        if height < own_height {
            return Ok("behind".into());
        }
        if height == own_height {
            let same = root == own_root;
            return Ok(if same { "in sync" } else { "diverged at the same height" }.into());
        }
        if let Some((refused, state)) = self.refused.get(&ip)
            && *refused == claim
        {
            return Ok(state.clone());
        }
        let blocks = match fetch_blocks(ip, own_height, height) {
            Ok(blocks) => blocks,
            Err(error) => return Ok(format!("unavailable: {error}")),
        };
        // Readers keep the old state until the new one is verified and stored.
        let detached = self.engine.read().unwrap().detached();
        let replayed = detached
            .map_err(|e| Refusal::Storage(e.to_string()))
            .and_then(|next| replay(next, blocks, root));
        match replayed {
            Ok(next) => {
                self.engine
                    .write()
                    .unwrap()
                    .adopt(next)
                    .map_err(|e| format!("cannot update the live store: {e}"))?;
                println!("synced to height={height} abci_root={} from {ip}", format_hex_32(&root));
                Ok("in sync".into())
            }
            Err(Refusal::Blocks(error)) => {
                let state = format!("refused: {error}");
                self.refused.insert(ip, (claim, state.clone()));
                Ok(state)
            }
            Err(Refusal::Storage(error)) => Ok(format!("checkpoint failed: {error}")),
        }
    }
}
