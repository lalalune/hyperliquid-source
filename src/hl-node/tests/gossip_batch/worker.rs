//! Two live sessions with a missing parent and an invalid signer. Loopback only.
use super::*;
use net_utils::{
    FramedTcpStream, GossipRpcRequest, PeerEntry, TcpListener,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use node_runtime::{
    Chain, GossipConfigInner, NodeError, SharedStreamMsg,
    gossip_config::GossipStartup,
    gossip_rpc::{GossipRpc, query_bootstrap_blocks, wire::Client},
    peer_sync::{
        ExecutionWait, MempoolLog, MempoolTx, NvExecution, NvExecutionUpdate, NvForwardIo,
        NvPeerIo, NvProposers, NvSender, NvStream, NvStreamCandidates, NvStreamError, NvStreamIo,
        NvWorkerExit,
    },
};
use node115_base::time::NaiveDateTime;
use node115_consensus::{
    BlockRuleError,
    nested_certificate::history::{Rounds, StakeHistory},
};
use std::{
    future::ready,
    net::{Ipv4Addr, SocketAddr, TcpStream},
    pin::pin,
    sync::{Arc, Mutex},
    task::{Context as Cx, Poll, Wake, Waker},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
type Admission = BlockAdmissionError<BlockRuleError<node115_consensus::ProposerError>>;

struct Local {
    socket: SocketAddr,
    readers: Vec<JoinHandle<()>>,
    exits: Vec<&'static str>,
    tx: usize,
    log: Option<MempoolLog>,
}

impl NvStreamIo for Local {
    fn now(&mut self) -> NaiveDateTime {
        NaiveDateTime::MIN
    }
    fn closed(&mut self) -> bool {
        self.exits.contains(&"signer")
    }
    fn override_fraction(&mut self) -> Option<f64> {
        None
    }
    fn warn(&mut self, _: ExecutionWait) {
        unreachable!()
    }
    fn wait(&mut self, _: Duration) {
        unreachable!()
    }
    fn send(&mut self, _: Client) -> bool {
        panic!("invalid batch reached execution")
    }
}

impl NvForwardIo<Admission> for Local {
    fn lagged(&mut self, _: Ipv4Addr, _: u64) {
        unreachable!()
    }
    fn record_tx(&mut self, tx: MempoolTx<'_>) {
        if let Some(log) = &mut self.log {
            log.record(
                tx,
                &node115_consensus::verification_primitives().curve,
                read_noop,
                || "1970-01-01T00:00:00".parse().unwrap(),
            );
        }
    }
    fn send_tx(&mut self, _: SharedStreamMsg) -> bool {
        self.tx += 1;
        false
    }
    fn disconnected(&mut self, peer: Ipv4Addr, error: Option<&NvStreamError<Admission>>) {
        assert_eq!(peer, IP);
        use NvStreamError::{Node, Verification};
        self.exits.push(match error {
            Some(Node(NodeError::PeerNoQuorumL1Hash)) => "greeting",
            Some(Verification(ClientBatchError::SignedBlock(
                BlockAdmissionError::InvalidSigner,
            ))) => "signer",
            Some(Node(NodeError::NvStreamClientBlockSend(_))) => "closed",
            None => "drained",
            other => panic!("unexpected exit {other:?}"),
        });
    }
}

impl NvPeerIo<Admission> for Local {
    type Stream = FramedTcpStream;
    fn random_word(&mut self) -> u64 {
        unreachable!()
    }
    fn connecting(&mut self, peer: Ipv4Addr) {
        assert_eq!(peer, IP)
    }
    async fn connect(
        &mut self,
        peer: Ipv4Addr,
        chain: Chain,
        greeting: TcpGreeting,
    ) -> Result<Self::Stream, NodeError> {
        assert_eq!((peer, chain), (IP, Chain::Testnet));
        let socket = TcpStream::connect(self.socket).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let framed = FramedTcpStream::new(socket, 10_000_000, 10_000_000).unwrap();
        NvStreamCandidates::greet_live(framed, greeting)
    }
    async fn discover(&mut self, _: Ipv4Addr) -> Result<Vec<PeerEntry>, NodeError> {
        unreachable!()
    }
    fn start_reader(&mut self, peer: Ipv4Addr, stream: Self::Stream, sender: NvSender) {
        assert_eq!(peer, IP);
        self.readers.push(thread::spawn(move || {
            sender.forward(stream).unwrap_err();
        }));
    }
}

struct Current(thread::Thread);
impl Wake for Current {
    fn wake(self: Arc<Self>) {
        self.0.unpark()
    }
}

#[test]
fn failed_greeting_then_rejected_signer_then_local_closure() {
    let mut frames =
        include_str!("../../../../research/work-items/RE-012-node115-gossip-nv-worker/frames.tsv")
            .lines()
            .map(|s| {
                (0..s.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                    .collect::<Vec<_>>()
            });
    let first = decode_client_blocks(&frames.next().unwrap(), 10_000_000)
        .unwrap()
        .unwrap()
        .pop()
        .unwrap();
    let address = first.block.header.address;
    let mut service = GossipRpc::default();
    service.retain_client(first);
    let listener = TcpListener::bind((IP, 0).into()).unwrap();
    let SocketAddr::V4(rpc) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let rpc_task = thread::spawn(move || {
        for _ in 0..2 {
            assert_eq!(
                service.serve_one(&listener).unwrap(),
                GossipRpcRequest::ClientBlocks {
                    start_height: 42,
                    end_height: 42
                }
            );
        }
    });
    let listener = TcpListener::bind((IP, 0).into()).unwrap();
    let socket = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let rows = frames.collect::<Vec<_>>();
        for tag in [2, 3, 3] {
            let (mut stream, _) = listener.accept().unwrap();
            let greeting = stream.recv_limited_bincode::<TcpGreeting>(1_000).unwrap();
            assert_eq!(
                greeting,
                TcpGreeting {
                    send_abci: false,
                    broadcast_group: BroadcastGroup::SplitClientBlocks,
                    id: TcpId::Live
                }
            );
            stream.send_bytes(&[tag], None, None).unwrap();
            if tag == 3 {
                for row in &rows {
                    stream.send_bytes(row, None, None).unwrap();
                }
            }
        }
    });
    let stakes = StakeSet {
        stakes: StakeMap::tree([(address, 1)]),
        validators: [address].into(),
        validator_count: 1,
    };
    let execution = Mutex::new(NvExecution {
        history: StakeHistory::new(Rounds::tree([]), 0, 0, 0),
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.7f64.to_bits(),
        },
        proposers: NvProposers::default(),
    });
    execution.lock().unwrap().apply_update(&NvExecutionUpdate {
        jailed: vec![(0, Default::default())],
        stakes: vec![(0, stakes)],
        execution: 0,
    });
    let mut config = GossipConfigInner::default_for_chain(Chain::Testnet, vec![IP]).unwrap();
    config.try_new_peers = false;
    config.split_client_blocks = true;
    let mut source = GossipStartup::Fixed(config);
    let mut local = Local {
        socket,
        readers: vec![],
        exits: vec![],
        tx: 0,
        log: None,
    };
    let mut stream = NvStream::new(41);
    let mut delays = vec![];
    {
        let mut task = pin!(stream.forward_client_blocks(
            &mut source,
            [3, 11],
            &execution,
            &mut local,
            async |peer, first, last, timeout| {
                assert_eq!(peer, *rpc.ip());
                query_bootstrap_blocks(rpc, first, last, timeout)
            },
            hl_node::gossip::verify_execution,
            |delay| {
                delays.push(delay);
                ready(())
            },
        ));
        let waker = Waker::from(Arc::new(Current(thread::current())));
        let mut cx = Cx::from_waker(&waker);
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            assert!(Instant::now() < until, "loopback worker stalled");
            match task.as_mut().poll(&mut cx) {
                Poll::Pending => thread::park_timeout(Duration::from_millis(100)),
                Poll::Ready(exit) => {
                    assert_eq!(exit.unwrap(), NvWorkerExit::ClientBlockSend);
                    break;
                }
            }
        }
    }
    assert_eq!(local.tx, 4);
    assert_eq!(local.exits, ["greeting", "signer", "closed"]);
    assert_eq!(delays, [Duration::from_secs(5), Duration::from_millis(100)]);
    assert_eq!((stream.pending(), stream.last_send_round()), (0, 41));
    server.join().unwrap();
    rpc_task.join().unwrap();
    for reader in local.readers {
        reader.join().unwrap();
    }
}

// Only the zero-field action in the two observed short MessagePack containers.
// 0x38d9829 reads a prefix. NamedAction::parse takes a complete named body.
fn read_noop(
    kind: u8,
    bytes: &[u8],
) -> Option<std::collections::BTreeMap<&'static str, &'static str>> {
    if kind != 0 {
        return None;
    }
    let rest = bytes
        .strip_prefix(b"\x81\xa4type")
        .or_else(|| bytes.strip_prefix(b"\x91"))?;
    let n = *rest.first()?;
    if !(0xa0..0xc0).contains(&n) {
        return None;
    }
    let mut map = b"\x81\xa4type".to_vec();
    map.extend_from_slice(rest.get(..=usize::from(n - 0xa0))?);
    let action = action_wire::user::NamedAction::parse(&map)?;
    let variant = action.variant();
    (variant.variant_name == "Noop").then(|| [("type", variant.wire_name)].into())
}

#[test]
fn mempool_recovers_the_broadcaster_before_decoding_actions() {
    use node_runtime::{gossip_rpc::wire::ReplayPayload, peer_sync::NvDisconnect};
    use std::fs;
    let root = std::env::temp_dir().join(format!("nv-noop-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let mut io = Local {
        socket: (IP, 0).into(),
        readers: vec![],
        exits: vec![],
        tx: 0,
        log: Some(MempoolLog::open(
            root.to_str().unwrap(),
            || "1970-01-01T00:00:00".parse().unwrap(),
            || 1,
        )),
    };
    let mut stream = NvStream::new(41);
    let (sender, receiver) = stream.start_channel([3, 11]);
    let mut lines = Vec::new();
    let input = include_str!(
        "../../../../research/work-items/RE-012-node115-gossip-nv-mempool/actions.tsv"
    );
    let decode = |s: &str| {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    for (i, row) in input.lines().skip(1).enumerate() {
        let c: Vec<_> = row.split('\t').collect();
        let bytes = decode(c[0]);
        if c[3] != "-" {
            lines.extend(decode(c[3]));
        }
        if i == 0 {
            // Invalid recovery byte and zero r/s both skip the writer.
            let mut bad = bytes.clone();
            *bad.last_mut().unwrap() = 2;
            sender.send(ReplayPayload::Tx(bad)).unwrap();
            let mut zero = bytes.clone();
            zero.last_chunk_mut::<65>().unwrap().fill(0);
            sender.send(ReplayPayload::Tx(zero)).unwrap();
        }
        sender.send(ReplayPayload::Tx(bytes)).unwrap();
    }
    drop(sender);
    let state = Mutex::new(NvExecution {
        history: StakeHistory::new(Rounds::tree([]), 0, 0, 0),
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.7f64.to_bits(),
        },
        proposers: NvProposers::default(),
    });
    {
        let mut future = pin!(receiver.forward(
            IP,
            &state,
            &mut io,
            async |_, _, _, _| unreachable!(),
            hl_node::gossip::verify_execution,
            |_| ready(())
        ));
        let mut cx = Cx::from_waker(Waker::noop());
        for _ in 0..16 {
            assert!(future.as_mut().poll(&mut cx).is_pending());
        }
        assert!(matches!(
            future.as_mut().poll(&mut cx),
            Poll::Ready(Ok(NvDisconnect::Reconnect))
        ));
    }
    assert_eq!(io.exits, ["drained"]);
    assert_eq!(io.tx, 16);
    drop(io);
    let actual = fs::read(root.join("data/mempool_txs/hourly/19700101/0")).unwrap();
    fs::remove_dir_all(root).unwrap();
    assert_eq!(lines.iter().filter(|c| **c == b'\n').count(), 7);
    assert_eq!(
        String::from_utf8(actual).unwrap(),
        String::from_utf8(lines).unwrap()
    );
}
