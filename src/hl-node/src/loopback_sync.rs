//! Block synchronization between offline nodes in separate processes.
//!
//! Only loopback addresses are accepted. The ports, framing and messages are
//! those of #115 (`Gossip` on 4001, `GossipRpc` on 4002, `AbciStream` on 3999).
//! The contents of the 3999 greeting are this engine's own.
//!
//! A state with stakes ([`nv_state`]) exchanges #115 `Client` records, checks
//! their certificates against those stakes, and serves live streams on 4001. A
//! state without them can check no certificate. It exchanges this engine's own
//! blocks, which no #115 node understands, and does not open 4001. A node that
//! listens itself also follows one of its peers on 4001 ([`live_stream`]), and
//! asks all of them in turn only while it has no stream.
//!
//! A peer first states its height and state root. Its blocks are kept only if
//! replaying them gives that root. The replay runs beside the engine in use,
//! which changes only after the new checkpoint is stored.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bincode_fork::{ByteVec, encode_to_vec, standard};
use net_utils::{
    AbciStreamGreeting, ClientBlocksError, FramedTcpStream, GossipRpcRequest, GossipRpcResponse,
    GossipStatus, GreetingHash, Hardfork, IpSemaphore, IpSemaphorePermit,
};
use node_runtime::connections::{
    ConnectionRegistry, GossipListener, GossipNext, GossipPeerPolicy, GossipSnapshot,
};
use node_runtime::gossip_config::GossipStartup;
use node_runtime::gossip_rpc::{GossipLimits, GossipRpc, REQUEST_LIMIT, verify_peer};
use node_runtime::node_port::NodePort;
use node_runtime::peer_sync::{
    BlockSink, ConsensusHook, NvExecution, NvExecutionPublisher, NvProposers, ReplayInput,
};
use node115_client_block_success::Client;
use node115_db::db_home::publish::Staging;

use crate::client_block_sync::{
    MAX_UNCONFIRMED_CLIENTS, client_block_digest, client_block_round, client_parent_hash,
    client_parent_round, decode_client_blocks_reply_exact, encode_client_blocks_reply,
    ClientBlockSyncError, VerifiedClientBatch, verify_client_batch_with_link,
};
use crate::engine::{
    MAX_CHECKPOINT_BYTES, NodeEngine, StrictConsensusHook, format_hex_32,
};
use crate::live_stream::{LiveStream, Relay, Subscription, sleep};
use crate::nv_state;
use crate::peer_loopback::block_ranges;
use crate::visor_state;

mod client_rpc;
// INFERRED #115 RE-012-peer-ingress. Reuse detached replay and adoption.
#[cfg(unix)]
pub mod ingress;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Longest silence accepted from either side of a connection.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Failure backoff after a slow/timed-out peer, matching `#115` `0x5a64aa0` (`5 s`).
const PEER_FAILURE_BACKOFF: Duration = Duration::from_secs(5);
/// Maximum window a single `poll()` waits for concurrent peer probes launched in
/// that poll before moving on with ready peers, preventing a silent peer from
/// imposing a 5-second head-of-line delay on healthy peers.
const FAST_PROBE_WINDOW: Duration = Duration::from_millis(250);

struct PeerProbe<P, R> {
    peer: P,
    elapsed: Duration,
    result: Result<R, String>,
}

/// Non-blocking concurrent peer prober with per-peer in-flight deduplication and
/// `#115`-aligned 5-second failure backoff for slow/timed-out peers.
struct PeerProber<P, R> {
    in_flight: BTreeSet<P>,
    backoff: BTreeMap<P, Instant>,
    tx: Sender<PeerProbe<P, R>>,
    rx: Receiver<PeerProbe<P, R>>,
}

impl<P: Copy + Ord, R> PeerProber<P, R> {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            in_flight: BTreeSet::new(),
            backoff: BTreeMap::new(),
            tx,
            rx,
        }
    }

    fn mark_slow_failure(&mut self, peer: P, elapsed: Duration) {
        if elapsed >= FAST_PROBE_WINDOW {
            self.backoff.insert(peer, Instant::now() + PEER_FAILURE_BACKOFF);
        }
    }

    fn clear_backoff(&mut self, peer: &P) {
        self.backoff.remove(peer);
    }

    /// Launch concurrent probes for all eligible peers (not currently in-flight
    /// and not in failure backoff), then return probes that complete within
    /// `FAST_PROBE_WINDOW` (plus any previously in-flight probes that finished).
    fn probe_batch(
        &mut self,
        peers: &[P],
        mut spawn_one: impl FnMut(P, Sender<PeerProbe<P, R>>),
        mut stop_early: impl FnMut() -> bool,
    ) -> Vec<PeerProbe<P, R>> {
        let mut ready = Vec::new();
        while let Ok(probe) = self.rx.try_recv() {
            self.in_flight.remove(&probe.peer);
            ready.push(probe);
        }

        let now = Instant::now();
        let mut launched = BTreeSet::new();
        for &peer in peers {
            if self.in_flight.contains(&peer) {
                continue;
            }
            if self.backoff.get(&peer).is_some_and(|&until| now < until) {
                continue;
            }
            self.in_flight.insert(peer);
            launched.insert(peer);
            spawn_one(peer, self.tx.clone());
        }

        let deadline = Instant::now() + FAST_PROBE_WINDOW;
        while !launched.is_empty() && !stop_early() {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match self.rx.recv_timeout(rem) {
                Ok(probe) => {
                    self.in_flight.remove(&probe.peer);
                    launched.remove(&probe.peer);
                    ready.push(probe);
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
            }
        }

        for probe in &ready {
            match &probe.result {
                Ok(_) => self.clear_backoff(&probe.peer),
                Err(_) => self.mark_slow_failure(probe.peer, probe.elapsed),
            }
        }
        let rank: BTreeMap<P, usize> = peers.iter().enumerate().map(|(i, &p)| (p, i)).collect();
        ready.sort_by_key(|probe| rank.get(&probe.peer).copied().unwrap_or(usize::MAX));
        ready
    }
}
const MAX_CONNECTIONS: usize = 16;
/// Requests and greetings are fixed records far below this size.
const SMALL_MESSAGE: u64 = 4096;
/// How often a live stream looks whether its peer is still there.
const STREAM_POLL: Duration = Duration::from_millis(100);
/// Maximum consecutive empty `ClientBlocks` chunks tolerated across a timeout skip
/// before refusing a hostile peer advertising an inflated `target_round`.
const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 1;
/// Per-request byte floor charged against `MAX_CHECKPOINT_BYTES` so tiny empty/stub
/// replies cannot amplify sequential TCP round-trips.
const MIN_BYTES_PER_CLIENT_BLOCKS_CHUNK: u64 = 4096;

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
    // #115 0x2b7a290 / 0x2ad43da uses tag 0 (20.0 s) as the chunk write deadline.
    stream.set_write_timeout(Some(Duration::from_secs_f64(
        net_utils::tcp::DEFAULT_WRITE_TIMEOUT_SECS,
    )))?;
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
    known_peer: bool,
    start_round: u64,
    end_round: u64,
) -> Result<Vec<ByteVec>, ClientBlocksError> {
    let blocks = engine.applied_blocks();
    // Non-quorum loopback peers are admitted into the server's registry after
    // dial-back verification on 4002/3999; unadmitted sources rely only on the
    // runtime's address exceptions (`127.0.0.1` and RFC 1918).
    limits.range(ip, known_peer, start_round, end_round, || {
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

/// #115 compares a peer's answer with the same fields of its own state
/// (`0x2add4bf..0x2add4ef`), and refuses a state from an earlier hardfork.
fn gossip_status(engine: &NodeEngine) -> GossipStatus {
    let [version, round] = engine.hardfork_pair();
    GossipStatus {
        hardfork_height: engine.initial_height(),
        latest_height: engine.latest_height(),
        hardfork: Hardfork { version, round },
        latest_consensus_round: Some(engine.latest_round()),
    }
}

fn answer_rpc(
    request: GossipRpcRequest,
    engine: &SharedEngine,
    limits: &GossipLimits,
    connections: &Mutex<ConnectionRegistry>,
    peers: &GossipRpc,
    ip: Ipv4Addr,
) -> Result<Vec<u8>, String> {
    let known = if matches!(request, GossipRpcRequest::ClientBlocks { .. }) {
        connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_expired(Instant::now());
        peers.child_peers().get(ip).is_some()
    } else {
        false
    };
    let reply = {
        let engine = engine.read().unwrap();
        match request {
            GossipRpcRequest::Peers => GossipRpcResponse::Peers(Vec::new()),
            GossipRpcRequest::Status => GossipRpcResponse::GossipStatus(Some(gossip_status(&engine))),
            GossipRpcRequest::ClientBlocks {
                start_height,
                end_height,
            } => GossipRpcResponse::ClientBlocks(blocks_in_range(
                &engine,
                limits,
                ip,
                known,
                start_height,
                end_height,
            )),
        }
    };
    encode_to_vec(reply, standard()).map_err(|e| e.to_string())
}

fn dial_back_loopback_ports(
    local: Ipv4Addr,
    ip: Ipv4Addr,
    rpc_port: u16,
    abci_port: u16,
) -> Result<(), String> {
    if !ip.is_loopback() || !local.is_loopback() {
        return Err("return check requires two loopback addresses".into());
    }
    let mut rpc = dial_addr(Some(local), SocketAddrV4::new(ip, rpc_port), SMALL_MESSAGE)?;
    rpc.send_bincode(GossipRpcRequest::Peers)
        .map_err(|e| e.to_string())?;
    let reply: GossipRpcResponse = rpc
        .recv_limited_bincode(SMALL_MESSAGE)
        .map_err(|e| e.to_string())?;
    if !matches!(reply, GossipRpcResponse::Peers(_)) {
        return Err("unexpected reply to Peers return check".into());
    }
    let _abci = dial_addr(Some(local), SocketAddrV4::new(ip, abci_port), SMALL_MESSAGE)?;
    Ok(())
}

/// Verify that a non-quorum listening loopback peer serves `4002` (`Peers`)
/// and `3999` (`AbciStream`) on its source address before admitting it to
/// `ClientBlocks`. States without stakes do not open port `4001`.
fn dial_back_loopback_peer(local: Ipv4Addr, ip: Ipv4Addr) -> Result<(), String> {
    dial_back_loopback_ports(
        local,
        ip,
        NodePort::GossipRpc.port(),
        NodePort::AbciStream.port(),
    )
}

/// Admit a verified non-quorum listening loopback peer into `connections`
/// without holding the mutex across network dial-back.
fn admit_non_quorum_peer_with(
    peer: Ipv4Addr,
    connections: &Mutex<ConnectionRegistry>,
    verify: impl FnOnce(Ipv4Addr) -> bool,
) {
    if peer == Ipv4Addr::LOCALHOST || peer.is_private() {
        return;
    }
    let now = Instant::now();
    {
        let mut table = connections.lock().unwrap_or_else(|e| e.into_inner());
        table.evict_expired(now);
        if table.is_connected(peer) {
            return;
        }
    }
    let started = Instant::now();
    if !verify(peer) {
        return;
    }
    let mut table = connections.lock().unwrap_or_else(|e| e.into_inner());
    let admitted_at = Instant::now();
    table.evict_expired(admitted_at);
    if !table.is_connected(peer) {
        let _ = table.admit_connection(peer, true, true, started.elapsed(), admitted_at);
    }
}

fn answer_greeting(mut stream: FramedTcpStream, engine: &SharedEngine) -> Result<(), String> {
    let _peer: AbciStreamGreeting =
        stream.recv_limited_bincode(SMALL_MESSAGE).map_err(|e| e.to_string())?;
    let reply = greeting(&engine.read().unwrap());
    stream.send_bincode(reply).map_err(|e| e.to_string())
}

/// INFERRED #115 RE-012-peer-ingress. One host can represent several
/// loopback nodes. Both checks at 0x2ae0920 must identify this listener.
async fn dial_back(local: Ipv4Addr, ip: Ipv4Addr) -> Result<(), String> {
    use net_utils::tcp::asynchronous::Stream;
    use tokio::net::TcpSocket;
    if !ip.is_loopback() || !local.is_loopback() {
        return Err("return check requires two loopback addresses".into());
    }
    // 0x2b6a979 and 0x2ae0e9e poll the timers only after Pending.
    // A blocking socket here would prevent the outer timer from firing.
    verify_peer(
        ip,
        async |addr| {
            let socket = TcpSocket::new_v4()?;
            socket.bind(SocketAddr::from((local, 0)))?;
            let stream = socket.connect(SocketAddr::V4(addr)).await?;
            Ok(Stream::new(stream, ip, addr.port()))
        },
        async |stream: &mut Stream, body, wait| stream.write_frame(body, wait).await,
        // 0x2b6a7d2 selects the Peers budget for both wire and LZ4 bounds.
        async |stream: &mut Stream, timed, desc, limit| {
            stream.read_bytes(timed, desc, limit, |_| {}).await
        },
        tokio::time::sleep,
    )
    .await
    .map_err(|e| e.to_string())
}

/// Serve one connection to 4001. The greeting replies and limits are those of
/// #115. An admitted stream gets everything that `relay` is given from then on.
fn serve_gossip(
    stream: TcpStream,
    ip: Ipv4Addr,
    connections: &Mutex<ConnectionRegistry>,
    log: &node_runtime::gossip_rpc::GossipConnectionLog,
    engine: &SharedEngine,
    relay: &Arc<Relay>,
    handshake: IpSemaphorePermit,
) -> Result<(), String> {
    let error = |e: &dyn fmt::Display| e.to_string();
    // INFERRED #115 RE-012-peer-ingress. Keep the accepted local endpoint
    // for the admission callback and the stream's periodic checks.
    let SocketAddr::V4(local) = stream.local_addr().map_err(|e| error(&e))? else {
        return Err("gossip requires IPv4".into());
    };
    // INFERRED #115 RE-012-peer-ingress. Drive both waits on this
    // connection's existing thread. The sender resumes after the check.
    let driver = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| error(&e))?;
    let verify = |peer| driver.block_on(dial_back(*local.ip(), peer));
    let started = Instant::now();
    let watch = stream.try_clone().map_err(|e| error(&e))?;
    let mut stream = framed(stream, REQUEST_LIMIT).map_err(|e| error(&e))?;
    let locked = || connections.lock().unwrap_or_else(|e| e.into_inner());
    // A local rule: the first verified block shows that there is a quorum.
    let verified = !engine.read().unwrap().verified_clients().is_empty();
    locked().set_quorum(verified);
    let mut subscription: Option<Subscription> = None;
    let mut listener =
        GossipListener::WithSharedRegistry { connections, policy: GossipPeerPolicy::Any };
    let lifetime = listener.handle_timeout();
    let session = listener
        .serve_gossip_greeting_with(
            &mut stream,
            |peer| verify(peer).is_ok(),
            // No state is offered to peers. #115 answers the same without one.
            || GossipSnapshot::from_client_block(None),
            || unreachable!("this listener has a registry"),
            |request| {
                if !request.send_abci {
                    subscription = Some(relay.register(ip, request.broadcast_group));
                }
            },
            started,
        )
        .map_err(|e| error(&e))?;
    drop(handshake);
    let Ok(session) = session else { return Ok(()) };
    let (GossipNext::Stream, Some(subscription)) = (session.next, subscription) else {
        return Ok(());
    };
    // INFERRED #115 RE-012-peer-ingress. The registered paths at 0x2ad028b
    // and 0x2ad42b3 start a separate check count after the initial claim.
    // Poll on this stream's thread, including during idle periods. The
    // local sleep future has no waker. Never hold the table while dialing.
    let mut checks = log.checks(ip);
    let mut ticks = std::pin::pin!(checks.run(
        sleep,
        |peer| std::future::ready(verify(peer)),
        node115_base::time::utc_now,
    ));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    let mut result = Ok(());
    while result.is_ok() && started.elapsed() < lifetime && still_open(&watch) {
        if let std::task::Poll::Ready(reason) = ticks.as_mut().poll(&mut context) {
            result = Err(reason);
            break;
        }
        match subscription.messages.recv_timeout(STREAM_POLL) {
            Ok(message) => {
                result = stream.send_bytes(message.as_bytes(), None, None).map_err(|e| error(&e));
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    locked().disconnect_stream(ip, started);
    result
}

/// A live peer sends nothing after its greeting, so only the end is looked for.
fn still_open(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let read = stream.peek(&mut [0]);
    stream.set_nonblocking(false).is_ok()
        && match read {
            Ok(count) => count != 0,
            Err(error) => error.kind() == ErrorKind::WouldBlock,
        }
}

/// Serve this node's blocks and state root on the #115 ports of `ip`. The
/// streams of 4001 get what the result is given.
pub fn serve(ip: Ipv4Addr, engine: &SharedEngine) -> Result<Arc<Relay>, String> {
    serve_with_gossip(ip, engine, None)
}

/// Serve this node's blocks and state root on the #115 ports of `ip`, applying
/// `gossip_startup` (`override_gossip_config.json` `n_gossip_peers`,
/// `reserved_peer_ips`, and live reload as in #115 `0x5645ad7` / `0x5a62925`)
/// to the 4001 gossip listener's [`ConnectionRegistry`].
pub fn serve_with_gossip(
    ip: Ipv4Addr,
    engine: &SharedEngine,
    gossip_startup: Option<GossipStartup>,
) -> Result<Arc<Relay>, String> {
    if !ip.is_loopback() {
        return Err(format!("{ip} is not an IPv4 loopback address"));
    }
    let (has_stakes, relay) = {
        let engine = engine.read().unwrap();
        (nv_state::has_stakes(&engine), Relay::new(engine.latest_round()))
    };
    let mut connections = ConnectionRegistry::for_gossip(!has_stakes);
    #[cfg(unix)]
    if let Some(startup) = gossip_startup {
        connections.set_gossip_startup(startup);
    }
    // The peers of 4001 are the ones that 4002 lists and knows.
    let peers = Arc::new(connections.gossip_rpc());
    // INFERRED #115 RE-012-peer-ingress. Share the table with the
    // registered listener's first-success writer, inside the data dir.
    let connection_log = if has_stakes {
        let dir = engine.read().unwrap().data_dir().to_owned();
        let home = if dir.file_name().is_some_and(|name| name == "data") {
            dir.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."))
        } else {
            &dir
        };
        let home = home.to_str().ok_or("gossip connection log requires a UTF-8 directory")?;
        std::fs::create_dir_all(std::path::Path::new(home).join("data/node_logs/gossip_connections"))
            .map_err(|e| format!("cannot prepare gossip connection log: {e}"))?;
        Some(Arc::new(connections.gossip_connection_log(
            home,
            node115_base::time::utc_now,
            || crate::live_stream::random_word() as u32,
        )))
    } else {
        None
    };
    let connections = Arc::new(Mutex::new(connections));
    let mut ports = vec![NodePort::GossipRpc, NodePort::AbciStream];
    if has_stakes {
        ports.push(NodePort::Gossip);
    }
    // Bind every port before spawning any serving thread: if a later bind
    // fails, the earlier listeners are dropped with the error instead of
    // serving on in a leaked thread that also blocks a retry.
    let addrs: Vec<SocketAddrV4> = ports
        .iter()
        .map(|port| SocketAddrV4::new(ip, port.port()))
        .collect();
    let listeners = bind_listeners(&addrs)?;
    for (port, listener) in ports.into_iter().zip(listeners) {
        let addr = SocketAddrV4::new(ip, port.port());
        let engine = Arc::clone(engine);
        let rpc = (port == NodePort::GossipRpc).then(|| Arc::new(GossipLimits::default()));
        let log = connection_log.clone().filter(|_| port == NodePort::Gossip);
        let (peers, connections) = (Arc::clone(&peers), Arc::clone(&connections));
        let relay = Arc::clone(&relay);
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
                let log = log.clone();
                let (peers, connections) = (Arc::clone(&peers), Arc::clone(&connections));
                let relay = Arc::clone(&relay);
                let _ = thread::Builder::new().spawn(move || {
                    if let Some(log) = log {
                        return serve_gossip(stream, peer, &connections, &log, &engine, &relay, permit);
                    }
                    let _permit = permit;
                    if let Some(limits) = rpc {
                        client_rpc::serve(stream, addr.port(), READ_TIMEOUT, |request| {
                            if has_stakes {
                                answer_client_blocks_rpc(request, &engine, &limits, &peers, peer)
                            } else {
                                answer_rpc(request, &engine, &limits, &connections, &peers, peer)
                            }
                        })
                    } else {
                        let local = stream.local_addr().ok().and_then(|addr| match addr {
                            SocketAddr::V4(v4) => Some(*v4.ip()),
                            SocketAddr::V6(_) => None,
                        });
                        framed(stream, SMALL_MESSAGE)
                            .map_err(|e| e.to_string())
                            .and_then(|mut s| {
                                let _peer: AbciStreamGreeting = s
                                    .recv_limited_bincode(SMALL_MESSAGE)
                                    .map_err(|e| e.to_string())?;
                                if !has_stakes
                                    && let Some(local) = local
                                {
                                    admit_non_quorum_peer_with(peer, &connections, |p| {
                                        dial_back_loopback_peer(local, p).is_ok()
                                    });
                                }
                                let reply = greeting(&engine.read().unwrap());
                                s.send_bincode(reply).map_err(|e| e.to_string())
                            })
                    }
                });
            }
        });
    }
    Ok(relay)
}

fn bind_listeners(addrs: &[SocketAddrV4]) -> Result<Vec<TcpListener>, String> {
    let mut listeners = Vec::with_capacity(addrs.len());
    for &addr in addrs {
        listeners
            .push(TcpListener::bind(addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?);
    }
    Ok(listeners)
}

fn dial(
    local: Option<Ipv4Addr>,
    ip: Ipv4Addr,
    port: NodePort,
    limit: u64,
) -> Result<FramedTcpStream, String> {
    dial_addr(local, SocketAddrV4::new(ip, port.port()), limit)
}

/// Height and state root stated by a peer.
type Claim = (u64, [u8; 32]);

fn query_claim(
    local: Option<Ipv4Addr>,
    ip: Ipv4Addr,
    own: AbciStreamGreeting,
) -> Result<Claim, String> {
    let mut stream = dial(local, ip, NodePort::AbciStream, SMALL_MESSAGE)?;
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
fn fetch_blocks(
    local: Option<Ipv4Addr>,
    ip: Ipv4Addr,
    own: u64,
    target: u64,
) -> Result<Vec<ByteVec>, String> {
    let mut blocks = Vec::new();
    let mut bytes = 0;
    for (start_height, end_height) in block_ranges(own, target) {
        let request = GossipRpcRequest::ClientBlocks { start_height, end_height };
        let limit = request.response_limit().min(MAX_CHECKPOINT_BYTES);
        let mut stream = dial(local, ip, NodePort::GossipRpc, limit)?;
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

/// Why the state did not change. A peer that claims something else is asked
/// again later. The other two end the node, as in #115: blocks that a peer serves
/// on request go through the same queue as those of its stream, and the thread
/// that applies them stores the checkpoints, with an `unwrap` (`0x54860a9`).
enum Refusal {
    Claim(String),
    Blocks(String),
    Storage(String),
}

/// `0x59ec3e1` writes this file under the data directory.
const FREEZE_FILE: &str = "hyperliquid_data/freeze_abci_height";
/// `0x5a6e4e4`.
const FREEZE_WAIT: Duration = Duration::from_secs(10_000_000_000);

/// What the second engine of #115 does after the block at the scheduled freeze
/// height (`0x59ec389`): the height as decimal text.
fn write_freeze_height(engine: &NodeEngine) -> Result<(), String> {
    let base = engine.data_dir();
    let path = base.join(FREEZE_FILE);
    let height = engine.latest_height().to_string();
    Staging::new(base.to_string_lossy())
        .write_bytes_to_file(height.as_bytes(), &path, &mut |mut command| {
            match command.status()? {
                status if status.success() => Ok(()),
                status => Err(std::io::Error::other(format!("mv: {status}"))),
            }
        })
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Follows a fixed set of loopback peers.
pub struct Follower {
    engine: SharedEngine,
    peers: Vec<Ipv4Addr>,
    /// Last state reported for each peer, so that only changes are printed.
    reported: BTreeMap<Ipv4Addr, String>,
    /// Last claim refused for each peer. Its blocks are not fetched again.
    refused: BTreeMap<Ipv4Addr, (Claim, String)>,
    /// Non-blocking concurrent claim prober for non-quorum loopback peers.
    prober: PeerProber<Ipv4Addr, Claim>,
    /// Follows `Client` records instead, when the state has stakes.
    quorum: Option<QcFollower>,
    /// Listening address of this follower, when it serves loopback ports.
    /// Catch-up dials bind it so the peer sees this listener, not 127.0.0.1.
    local: Option<Ipv4Addr>,
    relay: Option<Arc<Relay>>,
    live: Option<LiveStream>,
    /// Blocks from the live stream after the last commit proof.
    pending: Vec<Client>,
    /// The last live stream whose peer was also asked for its state.
    asked: u64,
}

impl Follower {
    /// `engine` must be at its last checkpoint, and only this may change it.
    pub fn new(engine: SharedEngine, peers: Vec<Ipv4Addr>) -> Self {
        let peer_ports = peers.iter().copied().map(ClientBlocksPeer::standard).collect();
        let quorum = QcFollower::from_state(&engine, peer_ports);
        Self {
            engine,
            peers,
            reported: BTreeMap::new(),
            refused: BTreeMap::new(),
            prober: PeerProber::new(),
            quorum,
            local: None,
            relay: None,
            live: None,
            pending: Vec::new(),
            asked: 0,
        }
    }

    /// Pass new blocks on to `relay`, the one of [`serve`] on `ip`, and follow
    /// one of the peers in `config` on 4001. A state without stakes has no 4001.
    /// `watched`: see [`LiveStream::start`].
    pub fn follow_live(
        &mut self,
        ip: Ipv4Addr,
        relay: Arc<Relay>,
        config: GossipStartup,
        watched: bool,
    ) {
        // INFERRED #115 RE-012-peer-ingress. Use the same source for
        // probes before admission and for catch-up on the open stream,
        // with or without stakes: a listening follower must not let the
        // OS pick 127.0.0.1 and hit the peer gate's localhost exception.
        self.local = Some(ip);
        let Some(quorum) = &mut self.quorum else { return };
        quorum.local = Some(ip);
        let (pair, round) = {
            let engine = self.engine.read().unwrap();
            (engine.hardfork_pair(), engine.latest_round())
        };
        let execution = Arc::clone(&quorum.consensus);
        self.live = Some(LiveStream::start(ip, config, pair, round, execution, watched));
        self.relay = Some(relay);
    }

    /// Ask every peer once. Failures are reported and retried on the next call.
    /// An error means that the live store could not follow a stored checkpoint.
    ///
    /// A peer with a live stream is asked once for each stream, and the others
    /// are not: a stream brings nothing until there is a new block, and its peer
    /// may be ahead when it opens.
    pub fn poll(&mut self) -> Result<(), String> {
        let (stream, live) = self.live.as_ref().map_or((0, None), LiveStream::current);
        if let Some(ip) = live {
            if stream == self.asked {
                return Ok(());
            }
            self.asked = stream;
            let state = match &mut self.quorum {
                None => self.sync_from(ip)?,
                Some(quorum) => {
                    let state = quorum.sync_from(ClientBlocksPeer::standard(ip))?;
                    self.after_blocks(ip)?;
                    state
                }
            };
            self.report_peer(ip, state);
            return Ok(());
        }

        if self.quorum.is_some() {
            let live_ref = self.live.as_ref();
            let probes = self.quorum.as_mut().unwrap().probe_peers(|| {
                live_ref.is_some_and(|l| l.current().1.is_some())
            });
            for probe in probes {
                if self.live.as_ref().is_some_and(|l| l.current().1.is_some()) {
                    break;
                }
                let ip = *probe.peer.gossip_rpc.ip();
                let state = self.quorum.as_mut().unwrap().apply_probe(probe)?;
                self.after_blocks(ip)?;
                self.report_peer(ip, state);
            }
            return Ok(());
        }

        let own_greeting = greeting(&self.engine.read().unwrap());
        let peers = self.peers.clone();
        let local = self.local;
        let live_ref = self.live.as_ref();
        let probes = self.prober.probe_batch(
            &peers,
            |ip, tx| {
                let own_greeting = own_greeting.clone();
                let _ = thread::Builder::new().spawn(move || {
                    let started = Instant::now();
                    let result = query_claim(local, ip, own_greeting);
                    let _ = tx.send(PeerProbe {
                        peer: ip,
                        elapsed: started.elapsed(),
                        result,
                    });
                });
            },
            || live_ref.is_some_and(|l| l.current().1.is_some()),
        );
        for probe in probes {
            if self.live.as_ref().is_some_and(|l| l.current().1.is_some()) {
                break;
            }
            let ip = probe.peer;
            let state = match probe.result {
                Ok(claim) => self.sync_from_claim(ip, claim)?,
                Err(error) => format!("unavailable: {error}"),
            };
            self.report_peer(ip, state);
        }
        Ok(())
    }

    fn report_peer(&mut self, ip: Ipv4Addr, state: String) {
        if self.reported.get(&ip) != Some(&state) {
            println!("loopback peer {ip}: {state}");
            self.reported.insert(ip, state);
        }
    }

    /// Relay and report the blocks that were just applied, if any.
    fn after_blocks(&mut self, ip: Ipv4Addr) -> Result<(), String> {
        let Some((height, root)) = self.quorum.as_mut().and_then(|quorum| quorum.synced.take())
        else {
            return Ok(());
        };
        // Relay first, like #115: who subscribes after the report gets later
        // blocks only.
        if let Some(relay) = &self.relay {
            let engine = self.engine.read().unwrap();
            engine.verified_clients().values().try_for_each(|client| relay.block(client))?;
        }
        println!("synced to height={height} abci_root={} from {ip}", format_hex_32(&root));
        if self.engine.read().unwrap().is_frozen() {
            println!("frozen at height={height}: no more blocks are applied");
            // Only this thread stops. The ports are served, and `/shutdown` works.
            loop {
                thread::sleep(FREEZE_WAIT);
            }
        }
        Ok(())
    }

    /// Take what the live stream brings for `duration`.
    ///
    /// # Panics
    /// If a verified block of the stream cannot be applied, as in #115. There it
    /// is an assertion of the worker (`0x5a6e3e2`) or of the engine (`0x5a06600`).
    /// Also if the new checkpoint cannot be stored.
    pub fn wait(&mut self, duration: Duration) -> Result<(), String> {
        let end = Instant::now() + duration;
        while let Some(live) = &mut self.live {
            let left = end.saturating_duration_since(Instant::now());
            match live.inbox.recv_timeout(left) {
                Ok(input) => self.receive(input)?,
                Err(RecvTimeoutError::Timeout) => return Ok(()),
                // `0x5a6e335`: the #115 worker returns when its queue is closed.
                Err(RecvTimeoutError::Disconnected) => {
                    if self.live.take().is_some_and(LiveStream::ends_node) {
                        return Err("the live stream has ended".into());
                    }
                }
            }
        }
        thread::sleep(end.saturating_duration_since(Instant::now()));
        Ok(())
    }

    /// Relay the input and all that has arrived since, and then apply the blocks
    /// up to the last commit proof. #115 also relays a block before it applies
    /// it (`0x5a6e1e0`), but applies each one before it reads the next. The blocks
    /// up to a commit proof arrive with it, so this shows only at the scheduled
    /// freeze height: nothing behind that block may be relayed.
    fn receive(&mut self, first: ReplayInput) -> Result<(), String> {
        let (Some(live), Some(relay), Some(quorum)) =
            (&mut self.live, &self.relay, &mut self.quorum)
        else {
            return Ok(());
        };
        let ip = live.current().1;
        let proof = |client: &Client| client.block.commit_proof.is_some();
        let (own, before_freeze) = {
            let engine = self.engine.read().unwrap();
            (engine.latest_round(), engine.blocks_before_freeze())
        };
        // The first blocks may be known from an answer to `poll`.
        let unknown = |client: &Client| client_block_round(&client.block.header.parent) > own;
        self.pending.retain(&unknown);
        let mut next = Some(first);
        while let Some(input) = next.take() {
            match input {
                ReplayInput::Tx(bytes) => relay.transaction(bytes.as_bytes())?,
                ReplayInput::Block(client) => {
                    relay.block(&client)?;
                    if unknown(&client) {
                        self.pending.push(*client);
                    }
                }
            }
            let last = before_freeze.is_some_and(|left| self.pending.len() as u64 >= left)
                && self.pending.last().is_some_and(&proof);
            if !last && self.pending.len() < MAX_UNCONFIRMED_CLIENTS && live.inbox.pending() > 0 {
                next = live.inbox.blocking_recv();
            }
        }
        let Some(last) = self.pending.iter().rposition(proof) else {
            return Ok(());
        };
        let clients = self.pending.drain(..=last).collect();
        match quorum.execute(clients, None)? {
            Ok(()) => self.after_blocks(ip.unwrap_or(Ipv4Addr::UNSPECIFIED)),
            Err(Refusal::Blocks(error) | Refusal::Claim(error)) => {
                panic!("cannot apply a block of the live stream: {error}")
            }
            Err(Refusal::Storage(error)) => panic!("cannot store the checkpoint: {error}"),
        }
    }

    fn sync_from(&mut self, ip: Ipv4Addr) -> Result<String, String> {
        let own_greeting = greeting(&self.engine.read().unwrap());
        let claim = match query_claim(self.local, ip, own_greeting) {
            Ok(claim) => claim,
            Err(error) => return Ok(format!("unavailable: {error}")),
        };
        self.sync_from_claim(ip, claim)
    }

    fn sync_from_claim(&mut self, ip: Ipv4Addr, claim: Claim) -> Result<String, String> {
        let (own_height, own_root) = {
            let engine = self.engine.read().unwrap();
            (engine.latest_height(), engine.abci_state_root())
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
        let fetch_started = Instant::now();
        let blocks = match fetch_blocks(self.local, ip, own_height, height) {
            Ok(blocks) => blocks,
            Err(error) => {
                self.prober.mark_slow_failure(ip, fetch_started.elapsed());
                return Ok(format!("unavailable: {error}"));
            }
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
            // These blocks carry no certificates, so they are only a claim.
            Err(Refusal::Blocks(error) | Refusal::Claim(error)) => {
                let state = format!("refused: {error}");
                self.refused.insert(ip, (claim, state.clone()));
                Ok(state)
            }
            Err(Refusal::Storage(error)) => Err(format!("cannot store the checkpoint: {error}")),
        }
    }
}

/// Loopback TCP endpoints of a peer serving real `#115` `ClientBlocks` and
/// `AbciStream` greetings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClientBlocksPeer {
    pub gossip_rpc: SocketAddrV4,
    pub abci_stream: SocketAddrV4,
}

impl ClientBlocksPeer {
    /// Standard `#115` ports (`GossipRpc` 4002, `AbciStream` 3999) on loopback `ip`.
    pub fn standard(ip: Ipv4Addr) -> Self {
        Self {
            gossip_rpc: SocketAddrV4::new(ip, NodePort::GossipRpc.port()),
            abci_stream: SocketAddrV4::new(ip, NodePort::AbciStream.port()),
        }
    }
}

/// Background loopback server speaking real `#115` `GossipRpc` (`ClientBlocks`
/// encoded by `node115-replay-wire-encoder` `0x5aaa810 -> 0x4fb65f0`) and
/// `AbciStream` greetings backed by `NodeEngine::verified_clients`.
pub struct ClientBlocksServer {
    peer: ClientBlocksPeer,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl ClientBlocksServer {
    /// Bind both listeners on IPv4 loopback addresses (port `0` selects an
    /// ephemeral port on macOS and Linux).
    pub fn bind(
        gossip_addr: SocketAddrV4,
        abci_addr: SocketAddrV4,
        engine: &SharedEngine,
    ) -> Result<Self, String> {
        if !gossip_addr.ip().is_loopback() || !abci_addr.ip().is_loopback() {
            return Err(format!(
                "{gossip_addr} / {abci_addr} must be IPv4 loopback addresses"
            ));
        }
        let gossip_listener = TcpListener::bind(gossip_addr)
            .map_err(|e| format!("cannot listen on {gossip_addr}: {e}"))?;
        let abci_listener = TcpListener::bind(abci_addr)
            .map_err(|e| format!("cannot listen on {abci_addr}: {e}"))?;
        let bound_gossip = match gossip_listener.local_addr().map_err(|e| e.to_string())? {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!("bound to IPv4 loopback"),
        };
        let bound_abci = match abci_listener.local_addr().map_err(|e| e.to_string())? {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!("bound to IPv4 loopback"),
        };
        gossip_listener
            .set_nonblocking(true)
            .map_err(|e| format!("cannot set nonblocking on {bound_gossip}: {e}"))?;
        abci_listener
            .set_nonblocking(true)
            .map_err(|e| format!("cannot set nonblocking on {bound_abci}: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::with_capacity(2);
        for (listener, is_rpc) in [(gossip_listener, true), (abci_listener, false)] {
            let engine = Arc::clone(engine);
            let stop = Arc::clone(&stop);
            let rpc = is_rpc.then(|| Arc::new(GossipLimits::default()));
            let slots = IpSemaphore::new("loopback_client_blocks", MAX_CONNECTIONS, MAX_CONNECTIONS);
            threads.push(thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, from)) => {
                            let SocketAddr::V4(remote) = from else {
                                continue;
                            };
                            if stream.set_nonblocking(false).is_err() {
                                continue;
                            }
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
                                    client_rpc::serve(
                                        stream,
                                        gossip_addr.port(),
                                        READ_TIMEOUT,
                                        |request| {
                                            let peers = GossipRpc::default();
                                            answer_client_blocks_rpc(request, &engine, &limits, &peers, peer)
                                        },
                                    )
                                } else {
                                    framed(stream, SMALL_MESSAGE)
                                        .map_err(|e| e.to_string())
                                        .and_then(|s| answer_greeting(s, &engine))
                                }
                            });
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            }));
        }
        Ok(Self {
            peer: ClientBlocksPeer {
                gossip_rpc: bound_gossip,
                abci_stream: bound_abci,
            },
            stop,
            threads,
        })
    }

    pub fn peer(&self) -> ClientBlocksPeer {
        self.peer
    }
}

impl Drop for ClientBlocksServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

/// Serve this node's verified `#115` `Client` blocks and state root on the
/// standard `#115` loopback ports (`4002` / `3999`) of `ip`.
pub fn serve_client_blocks(ip: Ipv4Addr, engine: &SharedEngine) -> Result<ClientBlocksServer, String> {
    let peer = ClientBlocksPeer::standard(ip);
    ClientBlocksServer::bind(peer.gossip_rpc, peer.abci_stream, engine)
}

fn answer_client_blocks_rpc(
    request: GossipRpcRequest,
    engine: &SharedEngine,
    limits: &GossipLimits,
    peers: &GossipRpc,
    ip: Ipv4Addr,
) -> Result<Vec<u8>, String> {
    let body = {
        let engine = engine.read().unwrap();
        match request {
            GossipRpcRequest::Peers => peers.respond(ip, &request).map_err(|e| e.to_string())?,
            GossipRpcRequest::Status => encode_to_vec(
                GossipRpcResponse::GossipStatus(Some(gossip_status(&engine))),
                standard(),
            )
            .map_err(|e| e.to_string())?,
            GossipRpcRequest::ClientBlocks {
                start_height,
                end_height,
            } => {
                let known = peers.child_peers().get(ip).is_some();
                match limits.range(ip, known, start_height, end_height, || {
                    engine.verified_client_bounds()
                }) {
                    Ok(range) => {
                        let clients = engine.verified_client_range(*range.start(), *range.end());
                        encode_client_blocks_reply(&clients).map_err(|e| e.to_string())?
                    }
                    Err(err) => encode_to_vec(GossipRpcResponse::ClientBlocks(Err(err)), standard())
                        .map_err(|e| e.to_string())?,
                }
            }
        }
    };
    Ok(body)
}

// INFERRED #115 RE-012-peer-ingress. The request gate at 0x5a5dc0e
// looks up the remote IPv4 address. Letting Linux pick 127.0.0.1 here
// would instead hit the exact localhost exception at 0x5a5dc16.
fn dial_addr(
    local: Option<Ipv4Addr>,
    addr: SocketAddrV4,
    limit: u64,
) -> Result<FramedTcpStream, String> {
    use socket2::{Domain, Socket, Type};
    let connect = || {
        let Some(local) = local else {
            return TcpStream::connect_timeout(&SocketAddr::V4(addr), CONNECT_TIMEOUT);
        };
        if !local.is_loopback() || !addr.ip().is_loopback() {
            return Err(std::io::Error::other("expected two loopback addresses"));
        }
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        socket.bind(&SocketAddrV4::new(local, 0).into())?;
        socket.connect_timeout(&addr.into(), CONNECT_TIMEOUT)?;
        Ok(socket.into())
    };
    connect()
        .and_then(|stream| framed(stream, limit))
        .map_err(|e| format!("cannot connect to {addr}: {e}"))
}

fn query_status_addr(local: Option<Ipv4Addr>, addr: SocketAddrV4) -> Result<GossipStatus, String> {
    let request = GossipRpcRequest::Status;
    let limit = request.response_limit();
    let mut stream = dial_addr(local, addr, limit)?;
    stream.send_bincode(request).map_err(|e| e.to_string())?;
    match stream
        .recv_limited_bincode(limit)
        .map_err(|e| e.to_string())?
    {
        GossipRpcResponse::GossipStatus(Some(status)) => Ok(status),
        GossipRpcResponse::GossipStatus(None) => Err("peer has no gossip status".into()),
        _ => Err("unexpected reply to Status".into()),
    }
}

fn query_claim_addr(
    local: Option<Ipv4Addr>,
    addr: SocketAddrV4,
    own: AbciStreamGreeting,
) -> Result<Claim, String> {
    let mut stream = dial_addr(local, addr, SMALL_MESSAGE)?;
    stream.send_bincode(own).map_err(|e| e.to_string())?;
    match stream
        .recv_limited_bincode(SMALL_MESSAGE)
        .map_err(|e| e.to_string())?
    {
        AbciStreamGreeting::Kind0 { blob, height, .. } => {
            let root = blob.0.try_into().map_err(|_| "greeting has no state root")?;
            Ok((height, root))
        }
        _ => Err("unexpected greeting".into()),
    }
}

/// Failure category when fetching and verifying real `#115` `ClientBlocks`.
#[derive(Debug)]
pub enum FetchClientBlocksError {
    /// Network, timeout, framing, or peer-side `ClientBlocksError`.
    Transport(String),
    /// Malformed `#115` wire payload, failed QC/signature/quorum verification,
    /// or truncated round coverage.
    Refused(String),
}

impl fmt::Display for FetchClientBlocksError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(msg) | Self::Refused(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for FetchClientBlocksError {}

/// Fetch `own_round + 1..=target_round` from `addr` in real `#115` `ClientBlocks`
/// wire format, decode every chunk strictly (`0x5aac7c0` / `0x5824f20` +
/// `0x4de6470`/`0x4dbf950`), and verify all Quorum Certificates, proposer
/// signatures, parent links, attachments, and `CommitProof`s BEFORE returning.
pub fn fetch_verified_client_blocks(
    addr: SocketAddrV4,
    own_round: u64,
    target_round: u64,
    expected_parent_hash: Option<[u8; 32]>,
    consensus: &NvExecution<NvProposers>,
) -> Result<Vec<Client>, FetchClientBlocksError> {
    fetch_client_blocks(None, addr, own_round, target_round, expected_parent_hash, |batch, round, hash| {
        verify_client_batch_with_link(batch, round, hash, consensus)
    })
}

/// `verify` gets each batch that ends with a commit proof, with the round and
/// digest of the block before it.
fn fetch_client_blocks(
    local: Option<Ipv4Addr>,
    addr: SocketAddrV4,
    own_round: u64,
    target_round: u64,
    expected_parent_hash: Option<[u8; 32]>,
    verify: impl Fn(&[Client], u64, Option<[u8; 32]>) -> Result<VerifiedClientBatch, ClientBlockSyncError>,
) -> Result<Vec<Client>, FetchClientBlocksError> {
    if target_round <= own_round {
        return Err(FetchClientBlocksError::Refused(format!(
            "target round {target_round} must exceed own round {own_round}"
        )));
    }
    let mut clients = Vec::new();
    let mut bytes = 0u64;
    let mut empty_chunks = 0usize;
    let mut expected_parent_round = own_round;
    let mut expected_next_parent_hash = expected_parent_hash;
    let mut batch_start_idx = 0usize;
    let mut batch_parent_round = own_round;
    let mut batch_parent_hash = expected_parent_hash;

    for (start_height, end_height) in block_ranges(own_round, target_round) {
        let request = GossipRpcRequest::ClientBlocks {
            start_height,
            end_height,
        };
        let limit = request.response_limit().min(MAX_CHECKPOINT_BYTES);
        let mut stream =
            dial_addr(local, addr, limit).map_err(FetchClientBlocksError::Transport)?;
        stream
            .send_bincode(request)
            .map_err(|e| FetchClientBlocksError::Transport(e.to_string()))?;
        let raw = stream
            .recv_bytes(None, None)
            .map_err(|e| FetchClientBlocksError::Transport(e.to_string()))?;
        bytes = bytes.saturating_add((raw.len() as u64).max(MIN_BYTES_PER_CLIENT_BLOCKS_CHUNK));
        if bytes > MAX_CHECKPOINT_BYTES {
            return Err(FetchClientBlocksError::Refused(format!(
                "client blocks exceed checkpoint limit of {MAX_CHECKPOINT_BYTES} bytes"
            )));
        }
        let decoded = decode_client_blocks_reply_exact(&raw, limit)
            .map_err(|e| FetchClientBlocksError::Refused(e.to_string()))?;
        let batch = match decoded {
            Ok(batch) => batch,
            Err(peer_err) => {
                return Err(FetchClientBlocksError::Transport(peer_err.to_string()));
            }
        };
        if batch.is_empty() {
            if end_height == target_round {
                return Err(FetchClientBlocksError::Refused(format!(
                    "peer returned empty final ClientBlocks chunk for {start_height}..={end_height}"
                )));
            }
            empty_chunks += 1;
            if empty_chunks > MAX_CONSECUTIVE_EMPTY_CHUNKS {
                return Err(FetchClientBlocksError::Refused(format!(
                    "peer returned {empty_chunks} consecutive empty ClientBlocks chunks before round {target_round}"
                )));
            }
            continue;
        }
        empty_chunks = 0;

        for client in batch {
            let round = client_block_round(&client.block.header.parent);
            if round < start_height || round > end_height {
                return Err(FetchClientBlocksError::Refused(format!(
                    "peer returned Client block for round {round} outside requested {start_height}..={end_height}"
                )));
            }
            let parent_round = client_parent_round(&client.block.header.parent);
            if parent_round != expected_parent_round || round <= expected_parent_round {
                return Err(FetchClientBlocksError::Refused(format!(
                    "Client block parent round mismatch: expected {expected_parent_round}, got parent {parent_round} -> round {round}"
                )));
            }
            if let Some(exp_hash) = expected_next_parent_hash {
                let found_hash = client_parent_hash(&client.block.header.parent);
                if found_hash != exp_hash {
                    return Err(FetchClientBlocksError::Refused(format!(
                        "parent block digest mismatch: expected {}, got {}",
                        format_hex_32(&exp_hash),
                        format_hex_32(&found_hash),
                    )));
                }
            }
            let digest = client_block_digest(&client.block.header);
            let has_commit_proof = client.block.commit_proof.is_some();
            clients.push(client);
            expected_parent_round = round;
            expected_next_parent_hash = Some(digest);

            if !has_commit_proof {
                if clients.len() - batch_start_idx > MAX_UNCONFIRMED_CLIENTS {
                    return Err(FetchClientBlocksError::Refused(format!(
                        "too many unconfirmed client blocks before CommitProof: {}",
                        clients.len() - batch_start_idx
                    )));
                }
                continue;
            }
            let verified = verify(
                &clients[batch_start_idx..],
                batch_parent_round,
                batch_parent_hash,
            )
            .map_err(|e| FetchClientBlocksError::Refused(e.to_string()))?;
            batch_start_idx = clients.len();
            batch_parent_round = verified.end_round;
            batch_parent_hash = Some(verified.last_block_digest);
        }
    }

    if clients.is_empty() {
        return Err(FetchClientBlocksError::Refused(
            "empty ClientBlocks batch".into(),
        ));
    }
    if batch_start_idx != clients.len() {
        return Err(FetchClientBlocksError::Refused(
            "unconfirmed client blocks missing closing CommitProof".into(),
        ));
    }
    if expected_parent_round != target_round {
        return Err(FetchClientBlocksError::Refused(format!(
            "verified ClientBlocks ended at round {expected_parent_round}, expected {target_round}"
        )));
    }
    Ok(clients)
}

type QcClaim = (u64, u64, [u8; 32]);

/// Follows loopback peers speaking real `#115` `ClientBlocks`, verifying every
/// Quorum Certificate and `CommitProof` BEFORE executing or checkpointing.
pub struct QcFollower {
    engine: SharedEngine,
    /// INFERRED #115. Set only for a listening follower with a live dialer.
    local: Option<Ipv4Addr>,
    consensus: Arc<Mutex<NvExecution<NvProposers>>>,
    peers: Vec<ClientBlocksPeer>,
    reported: BTreeMap<ClientBlocksPeer, String>,
    refused: BTreeMap<ClientBlocksPeer, (QcClaim, String)>,
    /// Non-blocking concurrent status+claim prober so a slow peer never blocks others.
    prober: PeerProber<ClientBlocksPeer, (GossipStatus, Claim)>,
    /// Publishes each new state to `consensus`, when that was read from it.
    publisher: Option<NvExecutionPublisher>,
    /// Height and state root last switched to, until they are reported.
    synced: Option<Claim>,
}

impl QcFollower {
    pub fn new(
        engine: SharedEngine,
        consensus: Arc<Mutex<NvExecution<NvProposers>>>,
        peers: Vec<ClientBlocksPeer>,
    ) -> Self {
        Self {
            engine,
            local: None,
            consensus,
            peers,
            reported: BTreeMap::new(),
            refused: BTreeMap::new(),
            prober: PeerProber::new(),
            publisher: None,
            synced: None,
        }
    }

    /// Check certificates against the stakes in the state of `engine`, and keep
    /// up with them. `None` when the state has none.
    pub fn from_state(engine: &SharedEngine, peers: Vec<ClientBlocksPeer>) -> Option<Self> {
        let (execution, publisher) = nv_state::from_checkpoint(&engine.read().unwrap())?;
        let mut follower = Self::new(Arc::clone(engine), Arc::new(Mutex::new(execution)), peers);
        follower.publisher = Some(publisher);
        Some(follower)
    }

    /// Last observed status string per peer.
    pub fn reported_states(&self) -> &BTreeMap<ClientBlocksPeer, String> {
        &self.reported
    }

    /// Ask eligible peers concurrently without waiting 5 s on silent/stalled
    /// peers. Hostile/unverified peers are refused fail-closed without mutating
    /// engine state or blocking honest peers.
    pub fn poll(&mut self) -> Result<(), String> {
        let probes = self.probe_peers(|| false);
        for probe in probes {
            let peer = probe.peer;
            let state = self.apply_probe(probe)?;
            self.reported.insert(peer, state);
        }
        Ok(())
    }

    fn probe_peers(
        &mut self,
        stop_early: impl FnMut() -> bool,
    ) -> Vec<PeerProbe<ClientBlocksPeer, (GossipStatus, Claim)>> {
        let own_greeting = greeting(&self.engine.read().unwrap());
        let peers = self.peers.clone();
        let local = self.local;
        self.prober.probe_batch(
            &peers,
            |peer, tx| {
                let own_greeting = own_greeting.clone();
                let _ = thread::Builder::new().spawn(move || {
                    let started = Instant::now();
                    let result = query_status_addr(local, peer.gossip_rpc).and_then(|status| {
                        Ok((status, query_claim_addr(local, peer.abci_stream, own_greeting)?))
                    });
                    let _ = tx.send(PeerProbe {
                        peer,
                        elapsed: started.elapsed(),
                        result,
                    });
                });
            },
            stop_early,
        )
    }

    fn apply_probe(
        &mut self,
        probe: PeerProbe<ClientBlocksPeer, (GossipStatus, Claim)>,
    ) -> Result<String, String> {
        let peer = probe.peer;
        let state = match probe.result {
            Ok((status, claim)) => self.sync_from_probed(peer, status, claim)?,
            Err(error) => format!("unavailable: {error}"),
        };
        self.reported.insert(peer, state.clone());
        Ok(state)
    }

    fn sync_from(&mut self, peer: ClientBlocksPeer) -> Result<String, String> {
        let own_greeting = greeting(&self.engine.read().unwrap());
        let status = match query_status_addr(self.local, peer.gossip_rpc) {
            Ok(status) => status,
            Err(error) => return Ok(format!("unavailable: {error}")),
        };
        let claim = match query_claim_addr(self.local, peer.abci_stream, own_greeting) {
            Ok(claim) => claim,
            Err(error) => return Ok(format!("unavailable: {error}")),
        };
        self.sync_from_probed(peer, status, claim)
    }

    fn sync_from_probed(
        &mut self,
        peer: ClientBlocksPeer,
        status: GossipStatus,
        (target_height, target_root): Claim,
    ) -> Result<String, String> {
        let (own_height, own_round, own_root, own_digest) = {
            let engine = self.engine.read().unwrap();
            (
                engine.latest_height(),
                engine.latest_round(),
                engine.abci_state_root(),
                engine.last_verified_block_digest(),
            )
        };
        let target_round = status
            .latest_consensus_round
            .unwrap_or(status.hardfork.round);
        if target_round < own_round {
            return Ok("behind".into());
        }
        if target_round == own_round {
            let same = target_height == own_height && target_root == own_root;
            return Ok(if same {
                "in sync"
            } else {
                "diverged at the same round"
            }
            .into());
        }
        let claim = (target_height, target_round, target_root);
        if let Some((refused, state)) = self.refused.get(&peer)
            && *refused == claim
        {
            return Ok(state.clone());
        }
        if target_height <= own_height {
            let state = format!(
                "refused: peer advanced round ({own_round} -> {target_round}) without advancing height ({target_height} <= {own_height})"
            );
            self.refused.insert(peer, (claim, state.clone()));
            return Ok(state);
        }
        let delta_height = target_height - own_height;
        let delta_round = target_round - own_round;
        if delta_height > delta_round {
            let state = format!(
                "refused: impossible peer claim: height advance {delta_height} exceeds round advance {delta_round}"
            );
            self.refused.insert(peer, (claim, state.clone()));
            return Ok(state);
        }

        // Pre-execution decode + full #115 QC & CommitProof verification runs
        // BEFORE constructing a detached engine or applying a single block.
        // The lock is not held while the peer is read: a live stream needs it.
        let fetch_started = Instant::now();
        let consensus = &self.consensus;
        let fetched = fetch_client_blocks(
            self.local,
            peer.gossip_rpc,
            own_round,
            target_round,
            own_digest,
            |batch, round, hash| {
                let consensus = consensus.lock().unwrap_or_else(|poison| poison.into_inner());
                verify_client_batch_with_link(batch, round, hash, &consensus)
            },
        );
        let clients = match fetched {
            Ok(clients) => clients,
            Err(FetchClientBlocksError::Transport(error)) => {
                self.prober.mark_slow_failure(peer, fetch_started.elapsed());
                return Ok(format!("unavailable: {error}"));
            }
            Err(FetchClientBlocksError::Refused(error)) => {
                let state = format!("refused: {error}");
                self.refused.insert(peer, (claim, state.clone()));
                return Ok(state);
            }
        };
        match self.execute(clients, Some((target_height, target_root)))? {
            Ok(()) => Ok("in sync".into()),
            Err(Refusal::Claim(error)) => {
                let state = format!("refused: {error}");
                self.refused.insert(peer, (claim, state.clone()));
                Ok(state)
            }
            Err(Refusal::Blocks(error)) => Err(format!("cannot apply a requested block: {error}")),
            Err(Refusal::Storage(error)) => Err(format!("cannot store the checkpoint: {error}")),
        }
    }

    /// Verify and replay `clients` beside the running engine, store the result
    /// and switch to it. It must have the claimed height and state root, if any.
    fn execute(
        &mut self,
        clients: Vec<Client>,
        claim: Option<Claim>,
    ) -> Result<Result<(), Refusal>, String> {
        let detached = self.engine.read().unwrap().detached();
        let replayed = detached
            .map_err(|e| Refusal::Storage(e.to_string()))
            .and_then(|mut next| {
                let consensus = self
                    .consensus
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                next.apply_verified_clients(clients, &consensus)
                    .map_err(|e| Refusal::Blocks(e.to_string()))?;
                drop(consensus);
                // A peer cannot know of a later state than the frozen one.
                let frozen_early = |height| next.is_frozen() && next.latest_height() < height;
                if let Some((height, root)) = claim
                    && !frozen_early(height)
                {
                    if next.latest_height() != height {
                        return Err(Refusal::Claim(format!(
                            "blocks give height {}, not the stated {height}",
                            next.latest_height()
                        )));
                    }
                    if next.abci_state_root() != root {
                        return Err(Refusal::Claim(format!(
                            "blocks give state root {}, not the stated {}",
                            next.abci_state_root_hex(),
                            format_hex_32(&root)
                        )));
                    }
                }
                next.persist_checkpoint()
                    .map_err(|e| Refusal::Storage(e.to_string()))?;
                visor_state::write(&next).map_err(Refusal::Storage)?;
                if next.is_frozen() {
                    write_freeze_height(&next).map_err(Refusal::Storage)?;
                }
                Ok(next)
            });
        let next = match replayed {
            Ok(next) => next,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let mut engine = self.engine.write().unwrap();
        engine.adopt(next).map_err(|e| format!("cannot update the live store: {e}"))?;
        if let Some(publisher) = &mut self.publisher {
            let mut execution =
                self.consensus.lock().unwrap_or_else(|poison| poison.into_inner());
            nv_state::publish(&engine, publisher, &mut execution);
        }
        self.synced = Some((engine.latest_height(), engine.abci_state_root()));
        Ok(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::NodeBlock;
    use global_constants::ChainName;
    use node_runtime::{Chain, GossipConfigInner};

    fn test_engine(label: &str, heights: u64) -> (std::path::PathBuf, SharedEngine) {
        let dir = std::env::temp_dir().join(format!(
            "hl-loopback-unit-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir.join("data")).unwrap();
        for h in 1..=heights {
            engine
                .apply_block(NodeBlock {
                    height: h,
                    round: h,
                    proposer_id: 0,
                    tx_payload: vec![1],
                    evm_kvs_writes: vec![(h.to_le_bytes().to_vec(), vec![1])],
                })
                .unwrap();
        }
        if heights > 0 {
            engine.persist_checkpoint().unwrap();
        }
        (dir, Arc::new(RwLock::new(engine)))
    }

    #[test]
    fn follow_live_records_local_address_without_stakes() {
        let (dir, engine) = test_engine("follow-live-local", 0);
        let peer_ip = Ipv4Addr::new(127, 0, 0, 2);
        let listen_ip = Ipv4Addr::new(127, 0, 0, 3);
        let mut follower = Follower::new(Arc::clone(&engine), vec![peer_ip]);
        assert!(follower.quorum.is_none());
        assert_eq!(follower.local, None);
        let config = GossipConfigInner::default_for_chain(Chain::Testnet, vec![peer_ip]).unwrap();
        follower.follow_live(
            listen_ip,
            Relay::new(0),
            GossipStartup::Fixed(config),
            true,
        );
        assert_eq!(follower.local, Some(listen_ip));
        assert!(follower.live.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_quorum_admission_gates_client_blocks_and_enforces_peer_limit() {
        let (dir, engine) = test_engine("non-quorum-admit", 2);
        let connections = Mutex::new(ConnectionRegistry::for_gossip(true));
        let peers = connections.lock().unwrap().gossip_rpc();
        let limits = GossipLimits::default();
        let request = GossipRpcRequest::ClientBlocks {
            start_height: 1,
            end_height: 2,
        };
        let decode = |raw: Vec<u8>| -> GossipRpcResponse {
            bincode_fork::decode_from_slice(&raw, standard()).unwrap().0
        };

        // 1. Unadmitted non-localhost loopback IP is rejected with PeerOnlyRequest.
        let unverified = Ipv4Addr::new(127, 0, 0, 41);
        let reply = decode(answer_rpc(request.clone(), &engine, &limits, &connections, &peers, unverified).unwrap());
        assert!(matches!(
            reply,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::PeerOnlyRequest))
        ));

        // 2. Failed dial-back leaves the IP unadmitted.
        admit_non_quorum_peer_with(unverified, &connections, |_| false);
        let reply = decode(answer_rpc(request.clone(), &engine, &limits, &connections, &peers, unverified).unwrap());
        assert!(matches!(
            reply,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::PeerOnlyRequest))
        ));

        // 3. Verified listening loopback peers up to DEFAULT_GOSSIP_PEERS (8) are admitted.
        for octet in 50u8..58 {
            let peer = Ipv4Addr::new(127, 0, 0, octet);
            admit_non_quorum_peer_with(peer, &connections, |_| true);
            let reply = decode(answer_rpc(request.clone(), &engine, &limits, &connections, &peers, peer).unwrap());
            assert!(
                matches!(reply, GossipRpcResponse::ClientBlocks(Ok(ref blocks)) if blocks.len() == 2),
                "admitted peer {peer} should read blocks: {reply:?}"
            );
        }

        // 4. Ninth ordinary peer hits MaxPeersReached and still gets PeerOnlyRequest.
        let ninth = Ipv4Addr::new(127, 0, 0, 58);
        admit_non_quorum_peer_with(ninth, &connections, |_| true);
        let reply = decode(answer_rpc(request.clone(), &engine, &limits, &connections, &peers, ninth).unwrap());
        assert!(matches!(
            reply,
            GossipRpcResponse::ClientBlocks(Err(ClientBlocksError::PeerOnlyRequest))
        ));

        // 5. Reserving the ninth peer allows admission despite full ordinary slots.
        let mut cfg = GossipConfigInner::default_for_chain(Chain::Testnet, vec![Ipv4Addr::LOCALHOST]).unwrap();
        cfg.reserved_peer_ips.insert(ninth);
        connections.lock().unwrap().set_gossip_config(&cfg);
        admit_non_quorum_peer_with(ninth, &connections, |_| true);
        let reply = decode(answer_rpc(request, &engine, &limits, &connections, &peers, ninth).unwrap());
        assert!(matches!(reply, GossipRpcResponse::ClientBlocks(Ok(ref blocks)) if blocks.len() == 2));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dial_back_loopback_ports_requires_peers_rpc_and_abci_listener() {
        let rpc_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let rpc_port = rpc_listener.local_addr().unwrap().port();
        let abci_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let abci_port = abci_listener.local_addr().unwrap().port();
        let closed_port = {
            let tmp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            tmp.local_addr().unwrap().port()
        };

        // Serve one valid Peers response, then one wrong response (GossipStatus).
        let rpc_handle = thread::spawn(move || {
            for reply in [
                GossipRpcResponse::Peers(Vec::new()),
                GossipRpcResponse::Peers(Vec::new()),
                GossipRpcResponse::GossipStatus(None),
            ] {
                let (stream, _) = rpc_listener.accept().unwrap();
                let mut stream = framed(stream, SMALL_MESSAGE).unwrap();
                let req: GossipRpcRequest = stream.recv_limited_bincode(SMALL_MESSAGE).unwrap();
                assert_eq!(req, GossipRpcRequest::Peers);
                stream.send_bincode(reply).unwrap();
            }
        });
        let abci_handle = thread::spawn(move || {
            let _ = abci_listener.accept().unwrap();
        });

        // 1. Both 4002 (Peers) and 3999 (AbciStream) listening -> Ok.
        dial_back_loopback_ports(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, rpc_port, abci_port)
            .unwrap();
        // 2. Missing AbciStream listener -> Err.
        assert!(
            dial_back_loopback_ports(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, rpc_port, closed_port)
                .is_err()
        );
        // 3. Wrong RPC response variant -> Err.
        assert!(
            dial_back_loopback_ports(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, rpc_port, abci_port)
                .is_err()
        );
        // 4. Closed RPC listener -> Err.
        assert!(
            dial_back_loopback_ports(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, closed_port, abci_port)
                .is_err()
        );

        rpc_handle.join().unwrap();
        abci_handle.join().unwrap();
    }

    #[test]
    fn bind_listeners_releases_earlier_ports_on_failure() {
        let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let occupied_addr = match occupied.local_addr().unwrap() {
            SocketAddr::V4(addr) => addr,
            SocketAddr::V6(_) => unreachable!(),
        };
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let free_addr = match probe.local_addr().unwrap() {
            SocketAddr::V4(addr) => addr,
            SocketAddr::V6(_) => unreachable!(),
        };
        drop(probe);
        assert!(bind_listeners(&[free_addr, occupied_addr]).is_err());
        // The earlier listener was dropped with the error, not left serving.
        let _rebound = TcpListener::bind(free_addr).unwrap();
    }
}
