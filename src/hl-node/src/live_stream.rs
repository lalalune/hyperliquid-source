//! Live streams (port 4001) between offline nodes: the relay to this node's own
//! peers, and the dialer that follows one peer.
//!
//! The dialer is `NvStream::forward_client_blocks` (#115 `0x5a82670`) with real
//! sockets. It asks one peer at a time in random order. A peer has five seconds
//! to accept a stream, and is dialed again every two seconds until then
//! (`0x5a64aa0`). After a failure it waits five seconds, and after a lost stream
//! 100 ms. Verified blocks and transactions go to the follower through one queue.
//! The follower relays each of them before it applies any block (`0x5a6e1e0`).
//!
//! Only loopback addresses are dialed. Every other one fails before a socket is
//! opened, also one from the override file or from a peer.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream};
use std::pin::pin;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use net_utils::gossip::{BroadcastGroup, TcpGreeting};
use net_utils::tcp::asynchronous::Stream;
use net_utils::{FramedTcpStream, GossipRpcRequest, GossipRpcResponse, PeerEntry};
use node_runtime::connections::{ReplayConnections, ReplaySchedule};
use node_runtime::gossip_config::GossipStartup;
use node_runtime::gossip_rpc::query_bootstrap_blocks_with;
use node_runtime::gossip_rpc::wire::ReplayPayload;
use node_runtime::node_port::NodePort;
use node_runtime::peer_sync::{
    ExecutionWait, NvExecution, NvForwardIo, NvInputError, NvPeerIo, NvProposers, NvSender,
    NvStream, NvStreamCandidates, NvStreamError, NvStreamIo, NvWireMessage, NvWorkerExit,
    ReplayInbox, ReplaySender,
};
use node_runtime::{Chain, NodeError, SharedStreamMsg};
use node115_base::scheduled::Task;
use node115_base::time::{NaiveDateTime, utc_now};
use node115_base::worker::{Observers, SchedulingObserver, handoff};
use node115_client_block_success::Client;
use node115_consensus::nested_certificate::keccak::keccak256;
use node115_consensus::{BlockAdmissionError, BlockRuleError, ProposerError};
use tokio::sync::oneshot;

use crate::client_block_sync::client_block_round;
use crate::gossip::verify_execution;

/// How many transactions #115 remembers for each stream that it serves. The
/// row gets this limit at `0x2ad22e1`, when the peer is admitted.
const KNOWN_TRANSACTIONS: usize = 1_000;
/// Transactions relayed once and not again. This is a local rule: without it
/// two nodes that follow each other would send a transaction around for ever.
const RELAYED_TRANSACTIONS: usize = 100_000;
/// `0x5a80918`, for a frame, its decompressed body and the decoder.
const MESSAGE_LIMIT: u64 = 10_000_000;

type Admission = BlockAdmissionError<BlockRuleError<ProposerError>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

pub(crate) fn random_word() -> u64 {
    RandomState::new().build_hasher().finish()
}

/// Passes blocks and transactions on to the peers that opened a stream.
pub struct Relay(Mutex<Streams>);

struct Streams {
    next_id: u64,
    connections: ReplayConnections,
    queues: BTreeMap<u64, Sender<SharedStreamMsg>>,
    /// Round of the last block sent. Blocks up to it are not sent again.
    round: u64,
    relayed: (HashSet<[u8; 32]>, VecDeque<[u8; 32]>),
}

/// The queue of one stream. Dropping it ends the relay to that stream.
pub struct Subscription {
    id: u64,
    relay: Arc<Relay>,
    pub messages: Receiver<SharedStreamMsg>,
}

impl Relay {
    pub fn new(round: u64) -> Arc<Self> {
        Arc::new(Self(Mutex::new(Streams {
            next_id: 0,
            connections: ReplayConnections::default(),
            queues: BTreeMap::new(),
            round,
            relayed: Default::default(),
        })))
    }

    pub fn register(self: &Arc<Self>, ip: Ipv4Addr, group: BroadcastGroup) -> Subscription {
        let (queue, messages) = channel();
        let mut streams = lock(&self.0);
        let id = streams.next_id;
        streams.next_id += 1;
        streams
            .connections
            .register(id, ip, group, KNOWN_TRANSACTIONS);
        streams.queues.insert(id, queue);
        Subscription {
            id,
            relay: Arc::clone(self),
            messages,
        }
    }

    /// Relay a verified block, unless it or a later one was relayed before.
    pub fn block(&self, client: &Client) -> Result<(), String> {
        let round = client_block_round(&client.block.header.parent);
        let mut streams = lock(&self.0);
        if round <= streams.round {
            return Ok(());
        }
        streams.round = round;
        let Client { block, attachments } = client.clone();
        streams.send(&ReplayPayload::Block {
            block: Box::new(block),
            attachments: Some(attachments),
        })
    }

    pub fn transaction(&self, bytes: &[u8]) -> Result<(), String> {
        let mut streams = lock(&self.0);
        let hash = keccak256(bytes);
        let (known, order) = &mut streams.relayed;
        if !known.insert(hash) {
            return Ok(());
        }
        order.push_back(hash);
        if order.len() > RELAYED_TRANSACTIONS
            && let Some(oldest) = order.pop_front()
        {
            known.remove(&oldest);
        }
        streams.send(&ReplayPayload::Tx(bytes.to_vec()))
    }
}

impl Streams {
    fn send(&mut self, payload: &ReplayPayload) -> Result<(), String> {
        let queues = &self.queues;
        self.connections
            .relay(
                payload,
                utc_now,
                ReplaySchedule::default,
                || random_word() as u32,
                // The default schedule makes every message due at once.
                |id, (_, message)| {
                    queues
                        .get(&id)
                        .is_some_and(|queue| queue.send(message).is_ok())
                },
            )
            .map_err(|e| format!("cannot relay: {e:?}"))
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut streams = lock(&self.relay.0);
        streams.connections.remove(self.id);
        streams.queues.remove(&self.id);
    }
}

struct Unpark(thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Run a future whose steps block, wait for another thread, or are timers of
/// [`sleep`].
pub(crate) fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            // The timers do not wake.
            Poll::Pending => thread::park_timeout(Duration::from_millis(10)),
        }
    }
}

pub(crate) fn sleep(duration: Duration) -> impl Future<Output = ()> {
    let end = Instant::now() + duration;
    std::future::poll_fn(move |_| {
        if Instant::now() < end {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
}

/// Connect from the address on which this node listens. A #115 peer dials the
/// address back that it sees, and serves blocks to the addresses of its streams.
fn dial(from: Ipv4Addr, to: Ipv4Addr, port: NodePort, limit: Duration) -> io::Result<TcpStream> {
    use socket2::{Domain, Socket, Type};
    if !to.is_loopback() {
        let text = format!("{to} is not a loopback address");
        return Err(io::Error::new(ErrorKind::InvalidInput, text));
    }
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    socket.bind(&SocketAddr::from((from, 0)).into())?;
    socket.connect_timeout(&SocketAddrV4::new(to, port.port()).into(), limit)?;
    Ok(socket.into())
}

fn gossip_error(error: impl ToString) -> NodeError {
    NodeError::Gossip(error.to_string())
}

/// INFERRED #115 RE-012-peer-ingress. Poll the frame before its timer
/// (0x5a80cb9, 0x5a80cf5). Drop the reader and sender on every exit.
fn read_messages(ip: Ipv4Addr, stream: TcpStream, sender: NvSender) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let driver = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    driver.block_on(async move {
        let socket = tokio::net::TcpStream::from_std(stream)?;
        let peer = Stream::new(socket, ip, NodePort::Gossip.port());
        let _ = sender
            .forward_timed(
                peer,
                async |stream, timed, description, limit, blocking| {
                    stream
                        .read_bincode::<NvWireMessage>(timed, description, limit, blocking)
                        .await
                },
                tokio::time::sleep,
            )
            .await;
        Ok(())
    })
}

/// The peer whose stream is open, and the number of streams opened so far.
type Current = (u64, Option<Ipv4Addr>);

struct Dialer {
    address: Ipv4Addr,
    follower: ReplaySender,
    current: Arc<Mutex<Current>>,
    socket: Option<TcpStream>,
    reported: BTreeMap<Ipv4Addr, String>,
}

impl Dialer {
    fn report(&mut self, ip: Ipv4Addr, state: String) {
        if self.reported.get(&ip) != Some(&state) {
            println!("live stream from {ip}: {state}");
            self.reported.insert(ip, state);
        }
    }
}

impl NvStreamIo for Dialer {
    fn now(&mut self) -> NaiveDateTime {
        utc_now()
    }

    fn closed(&mut self) -> bool {
        self.follower.is_closed()
    }

    fn override_fraction(&mut self) -> Option<f64> {
        None
    }

    fn warn(&mut self, wait: ExecutionWait) {
        eprintln!("live stream waits for execution: {wait:?}");
    }

    fn wait(&mut self, delay: Duration) {
        thread::sleep(delay);
    }

    fn send(&mut self, client: Client) -> bool {
        self.follower.send(client)
    }
}

impl NvForwardIo<Admission> for Dialer {
    fn lagged(&mut self, peer: Ipv4Addr, dropped: u64) {
        eprintln!("live stream from {peer}: {dropped} messages dropped");
    }

    fn send_tx(&mut self, tx: SharedStreamMsg) -> bool {
        self.follower.send_tx(tx)
    }

    fn disconnected(&mut self, peer: Ipv4Addr, error: Option<&NvStreamError<Admission>>) {
        lock(&self.current).1 = None;
        // A peer allows two streams for an address. Do not leave this one to
        // the reader, which only looks at the receiver after a message.
        if let Some(socket) = self.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        let state = match error {
            None => "ended".into(),
            Some(NvStreamError::Node(error)) => format!("unavailable: {error}"),
            Some(NvStreamError::Verification(error)) => format!("refused: {error:?}"),
        };
        self.report(peer, state);
    }
}

// INFERRED #115 RE-012-peer-ingress. The live Peers call at 0x5a85a2c
// reaches the same dial loop as ClientBlocks. A refused connection waits
// two seconds (0x5a6aac5, 0x5a6b33a) before retrying at 0x5a6b16b.
// The loopback guard is local policy and must still fail immediately.
fn discover_until(
    deadline: Instant,
    mut connect: impl FnMut(Duration) -> io::Result<TcpStream>,
) -> Result<Vec<PeerEntry>, NodeError> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(gossip_error(io::Error::from(ErrorKind::TimedOut)));
        }
        match connect(left) {
            Ok(socket) => return discover_peers(socket, deadline),
            Err(error) if error.kind() == ErrorKind::InvalidInput => return Err(gossip_error(error)),
            Err(_) => {
                let left = deadline.saturating_duration_since(Instant::now());
                thread::sleep(left.min(Duration::from_secs(2)));
            }
        }
    }
}

/// Ask one peer for its peers under one deadline for the whole exchange.
/// A socket timeout alone applies per read/write syscall, so a peer that
/// trickles its reply a byte at a time would reset it on every byte and
/// stall discovery (and with it the dialer) far past `deadline`.
fn discover_peers(stream: TcpStream, deadline: Instant) -> Result<Vec<PeerEntry>, NodeError> {
    let request = GossipRpcRequest::Peers;
    let size = request.response_limit();
    let mut stream = FramedTcpStream::new(stream, size, size).map_err(gossip_error)?;
    match stream
        .exchange_until(request, size, deadline)
        .map_err(gossip_error)?
    {
        GossipRpcResponse::Peers(peers) => Ok(peers),
        _ => Err(gossip_error("unexpected reply to Peers")),
    }
}

impl NvPeerIo<Admission> for Dialer {
    type Stream = TcpStream;

    fn random_word(&mut self) -> u64 {
        random_word()
    }

    fn connecting(&mut self, _: Ipv4Addr) {}

    async fn connect(
        &mut self,
        ip: Ipv4Addr,
        _: Chain,
        greeting: TcpGreeting,
    ) -> Result<TcpStream, NodeError> {
        if !ip.is_loopback() {
            return Err(NodeError::Config(format!("{ip} is not a loopback address")));
        }
        // INFERRED #115 RE-012-peer-ingress. Retain only the socket
        // accepted by the greeting. A failed stream drops at 0x5a66fb1.
        let accepted = NvStreamCandidates::connect_live(greeting, |left| {
            let stream = dial(self.address, ip, NodePort::Gossip, left).map_err(gossip_error)?;
            FramedTcpStream::new(stream, MESSAGE_LIMIT, MESSAGE_LIMIT).map_err(gossip_error)
        })?;
        Ok(accepted.into_inner())
    }

    async fn discover(&mut self, ip: Ipv4Addr) -> Result<Vec<PeerEntry>, NodeError> {
        // #115 RE-012. Peers at 0x5a85a2c enters the same request as
        // bootstrap. It starts a ten-second timer at 0x5a6a6e5..0x5a6a7f4.
        // The five seconds at 0x5a86a00 are a separate wait after failure.
        discover_until(Instant::now() + Duration::from_secs(10), |left| {
            dial(self.address, ip, NodePort::GossipRpc, left)
        })
    }

    fn start_reader(&mut self, ip: Ipv4Addr, peer: TcpStream, sender: NvSender) {
        self.socket = peer.try_clone().ok();
        thread::spawn(move || {
            if let Err(error) = read_messages(ip, peer, sender) {
                eprintln!("live stream from {ip}: cannot start reader: {error}");
            }
        });
        self.report(ip, "open".into());
        let mut current = lock(&self.current);
        *current = (current.0 + 1, Some(ip));
    }
}

/// Text of the #115 panic behind `error`, if it is one.
fn panic_text(error: &NvInputError) -> Option<String> {
    match error {
        // `assert_eq!` at nv_stream.rs:237:37 (0x5a88b17), before the round is read.
        NvInputError::Hardfork { incoming, expected } => {
            let text = |[version, round]: &[u64; 2]| {
                format!("Hardfork {{ version: {version}, round: {round} }}")
            };
            Some(format!(
                "assertion `left == right` failed\n  left: {}\n right: {}",
                text(incoming),
                text(expected)
            ))
        }
        // nv_stream.rs:412:17 (0x5a88d17): more than 30,000 rounds to ask for.
        NvInputError::Span(_) => Some("too many blocks to request".into()),
        NvInputError::Frame(_) => None,
    }
}

/// #115 samples how its named tasks are scheduled. This node keeps no samples.
struct NoSamples;

impl SchedulingObserver for NoSamples {
    fn create(_: &str, _: f64, _: f64) -> Self {
        Self
    }

    fn record(&mut self, _: u64, _: f64) {}
}

/// The #115 launcher of named tasks (`0x15d6730`). After the end of the task or
/// a panic in it comes a warning, 20 s in which the rest of the node goes on, and
/// exit status 1.
pub(crate) fn spawn_forever(name: &str, task: Task) {
    static OBSERVERS: Observers<NoSamples> = Observers::new();
    handoff(
        name,
        true,
        task,
        || &OBSERVERS,
        |message| eprintln!("WARN {message}"),
        |code| std::process::exit(code),
    );
}

/// Stands for the stream in that launcher. The task ends when the sender does,
/// and panics with the text that it gets.
fn watched_task() -> oneshot::Sender<String> {
    let (end, ended) = oneshot::channel();
    spawn_forever(
        "nv_stream_forward_client_blocks",
        Box::pin(async move {
            if let Ok(text) = ended.await {
                // The text was printed by the thread of the stream.
                std::panic::resume_unwind(Box::<String>::new(text));
            }
        }),
    );
    end
}

/// The follower's end of the dialer.
pub(crate) struct LiveStream {
    pub inbox: ReplayInbox,
    current: Arc<Mutex<Current>>,
    /// Gives true after a panic that ends the node.
    thread: thread::JoinHandle<bool>,
}

impl LiveStream {
    /// Dial from `address` until the inbox is dropped. `execution` must follow
    /// the state to which the received blocks are applied, now at `round`.
    ///
    /// `watched` is true for a non-validator: #115 names the task only then
    /// (`0x5a81ffe`), and only a named task ends the process when it panics.
    ///
    /// # Panics
    /// If `watched`, outside a Tokio runtime with timers.
    pub fn start(
        address: Ipv4Addr,
        mut config: GossipStartup,
        hardfork: [u64; 2],
        round: u64,
        execution: Arc<Mutex<NvExecution<NvProposers>>>,
        watched: bool,
    ) -> Self {
        let (follower, inbox) = ReplayInbox::channel();
        let current = Arc::new(Mutex::new((0, None)));
        let mut dialer = Dialer {
            address,
            follower,
            current: Arc::clone(&current),
            socket: None,
            reported: BTreeMap::new(),
        };
        let task = watched.then(watched_task);
        let thread = thread::spawn(move || {
            let exit = block_on(NvStream::new(round).forward_client_blocks(
                &mut config,
                hardfork,
                &execution,
                &mut dialer,
                async |ip, first, last, budget| {
                    let port = NodePort::GossipRpc;
                    let connect = |left| dial(address, ip, port, left);
                    query_bootstrap_blocks_with(connect, port.port(), first, last, budget)
                },
                verify_execution,
                sleep,
            ));
            if let Err(error) = &exit
                && let Some(text) = panic_text(error)
            {
                eprintln!("live stream panicked: {text}");
                if let Some(task) = task {
                    let _ = task.send(text);
                    return true;
                }
            }
            // The other ends are of this node only: #115 looks for a peer for
            // ever, and its queue is open as long as the process. So the task
            // must not end with them.
            std::mem::forget(task);
            match exit {
                Ok(NvWorkerExit::ClientBlockSend) => {}
                // This node still has its peers to ask.
                other => {
                    lock(&dialer.current).1 = None;
                    eprintln!("live stream stopped: {other:?}");
                }
            }
            false
        });
        Self {
            inbox,
            current,
            thread,
        }
    }

    /// After `inbox` was closed: did the stream end with a panic that also ends
    /// the node?
    pub fn ends_node(self) -> bool {
        self.thread.join().unwrap_or(true)
    }

    pub fn current(&self) -> Current {
        *lock(&self.current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_addresses_are_dialed() {
        let mut dialer = Dialer {
            address: Ipv4Addr::LOCALHOST,
            follower: ReplayInbox::channel().0,
            current: Default::default(),
            socket: None,
            reported: BTreeMap::new(),
        };
        // The bind error of a source that is not ours would come first if a
        // socket were opened.
        let (from, to) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
        let error = dial(from, to, NodePort::Gossip, Duration::from_secs(1)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        let started = Instant::now();
        let greeting = TcpGreeting {
            send_abci: false,
            broadcast_group: BroadcastGroup::Default,
            id: net_utils::gossip::TcpId::Live,
        };
        let refused = NodeError::Config("192.0.2.2 is not a loopback address".into());
        let connected = block_on(dialer.connect(to, Chain::Testnet, greeting));
        assert_eq!(connected.unwrap_err(), refused);
        let NodeError::Gossip(text) = block_on(dialer.discover(to)).unwrap_err() else {
            panic!()
        };
        assert_eq!(text, "192.0.2.2 is not a loopback address");
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    // INFERRED #115 RE-012-peer-ingress. A refused dial is retryable.
    // A short reply after sending the request must never trigger a replay.
    #[test]
    fn discovery_retries_only_the_dial_and_keeps_the_original_deadline() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            use std::io::Read;
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut request = [0; 6];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request, [0, 0, 0, 1, 0, 1]);
        });
        let start = Instant::now();
        let mut attempts = 0;
        let result = discover_until(start + Duration::from_secs(10), |left| {
            attempts += 1;
            match attempts {
                1 => Err(ErrorKind::ConnectionRefused.into()),
                2 => {
                    assert!(start.elapsed() >= Duration::from_secs(2));
                    assert!(left <= Duration::from_secs(8));
                    TcpStream::connect_timeout(&address, left)
                }
                _ => panic!("replayed Peers after EOF"),
            }
        });
        peer.join().unwrap();
        assert!(result.is_err());
        assert_eq!(attempts, 2);
        println!("Peers requests=1 attempts={attempts} elapsed={:?}", start.elapsed());

        let start = Instant::now();
        let mut attempts = 0;
        let result = discover_until(start + Duration::from_millis(125), |_| {
            attempts += 1;
            Err(ErrorKind::ConnectionRefused.into())
        });
        assert!(result.is_err());
        assert_eq!(attempts, 1);
        assert!((Duration::from_millis(125)..Duration::from_secs(2)).contains(&start.elapsed()));
        println!("Peers requests=0 attempts={attempts} elapsed={:?}", start.elapsed());
    }

    #[test]
    fn discovery_accepts_a_complete_peers_reply() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let entry = PeerEntry { ip: Ipv4Addr::LOCALHOST, is_validator: true, value: 7 };
        let peer = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let size = GossipRpcRequest::Peers.response_limit();
            let mut server = FramedTcpStream::new(stream, size, size).unwrap();
            let request: GossipRpcRequest = server.recv_limited_bincode(size).unwrap();
            assert_eq!(request, GossipRpcRequest::Peers);
            server.send_bincode(GossipRpcResponse::Peers(vec![entry])).unwrap();
        });
        let stream = TcpStream::connect(address).unwrap();
        let reply = discover_peers(stream, Instant::now() + Duration::from_secs(2));
        peer.join().unwrap();
        assert_eq!(reply.unwrap(), vec![entry]);
    }

    #[test]
    fn discovery_deadline_bounds_a_trickling_reply() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0; 64];
            let _ = socket.read(&mut request);
            // One byte every 150 ms: each read succeeds well inside a
            // per-syscall timeout, but the reply never completes.
            for byte in 0..20u8 {
                if socket.write_all(&[byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(150));
            }
        });
        let stream = TcpStream::connect(address).unwrap();
        let started = Instant::now();
        let result = discover_peers(stream, started + Duration::from_millis(400));
        assert!(result.is_err(), "trickling reply must hit the deadline");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "discovery took {:?}",
            started.elapsed()
        );
        peer.join().unwrap();
    }
}
