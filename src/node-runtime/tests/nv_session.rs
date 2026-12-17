//! Compare completed live frames with #115 0x5a806f0 and 0x5a82670.
use net_utils::{
    FramedTcpStream, TcpError, TcpListener,
    gossip::{BroadcastGroup, TcpGreeting, TcpId},
};
use node_runtime::{
    Chain, GossipConfigInner, NodeError, SharedStreamMsg,
    gossip_rpc::wire::{Client, Parent, ReplayPayload, decode_replay_payload_prefix},
    peer_sync::{
        ExecutionWait, NvExecution, NvInput, NvInputError, NvSession, NvStream, NvStreamCandidates,
        NvStreamError, NvStreamIo, ReplayOutcome,
    },
};
use node115_base::time::NaiveDateTime;
use node115_nested_certificate_decision::{
    Context,
    history::{Rounds, StakeHistory},
};
use std::{
    io::Write,
    net::{Ipv4Addr, TcpStream},
    ops::ControlFlow,
    sync::Mutex,
    thread,
    time::Duration,
};

const BODIES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-session/bodies.tsv");
const DECISIONS: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-session/decisions.tsv");
const PREFIXES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-session/prefix.tsv");

fn bytes(raw: &str) -> Vec<u8> {
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(data: &[u8]) -> String {
    data.iter().map(|v| format!("{v:02x}")).collect()
}
fn indices(raw: &str) -> Vec<usize> {
    raw.split(',')
        .filter(|s| *s != "-")
        .map(|s| s.parse().unwrap())
        .collect()
}

fn connect(
    frames: impl Iterator<Item = Vec<u8>> + Send + 'static,
) -> (FramedTcpStream, thread::JoinHandle<()>) {
    let local = Ipv4Addr::LOCALHOST;
    let listener = TcpListener::bind((local, 0).into()).unwrap();
    let addr = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        assert_eq!(
            socket.recv_limited_bincode::<TcpGreeting>(1000).unwrap(),
            TcpGreeting {
                send_abci: false,
                broadcast_group: BroadcastGroup::SplitClientBlocks,
                id: TcpId::Live
            }
        );
        socket.send_bytes(&[3], None, None).unwrap();
        for frame in frames {
            socket.send_bytes(&frame, None, None).unwrap();
        }
    });
    let mut cfg = GossipConfigInner::default_for_chain(Chain::Testnet, vec![local]).unwrap();
    cfg.split_client_blocks = true;
    let mut candidates = NvStreamCandidates::new(&cfg);
    let (_, peer) = candidates
        .attempt_live(
            || panic!(),
            |ip, chain| {
                assert_eq!((ip, chain), (local, Chain::Testnet));
                let socket = TcpStream::connect(addr).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                Ok(FramedTcpStream::new(socket, 11_000_000, 11_000_000).unwrap())
            },
            |_| panic!(),
        )
        .unwrap()
        .unwrap();
    (peer, worker)
}

struct NoProof;
impl NvStreamIo for NoProof {
    fn now(&mut self) -> NaiveDateTime {
        panic!("unconfirmed")
    }
    fn closed(&mut self) -> bool {
        panic!("unconfirmed")
    }
    fn override_fraction(&mut self) -> Option<f64> {
        panic!("unconfirmed")
    }
    fn warn(&mut self, _: ExecutionWait) {
        panic!("unconfirmed")
    }
    fn wait(&mut self, _: Duration) {
        panic!("unconfirmed")
    }
    fn send(&mut self, _: Client) -> bool {
        panic!("unconfirmed")
    }
}

#[test]
fn reconnect_cache_delivery_and_parent_selection() {
    let bodies: Vec<_> = BODIES.lines().map(bytes).collect();
    let frames = bodies.clone();
    let (mut peer, worker) = connect(
        DECISIONS
            .lines()
            .skip(1)
            .flat_map(|line| indices(line.split('\t').next().unwrap()))
            .map(move |i| frames[i].clone()),
    );
    let state = Mutex::new(NvExecution {
        history: StakeHistory::new(Rounds::tree([]), 0, 0, 0),
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.7f64.to_bits(),
        },
        proposers: (),
    });
    let ReplayPayload::Block { block, .. } = decode_replay_payload_prefix(&bodies[0], 10_000_000)
        .result
        .unwrap()
    else {
        unreachable!()
    };
    let mut count = 0;
    for (i, line) in DECISIONS.lines().skip(1).enumerate() {
        let cols: Vec<_> = line.split('\t').collect();
        let ids = indices(cols[0]);
        let start = cols[1].parse().unwrap();
        let closed = indices(cols[3]);
        let expected = [cols[4].parse().unwrap(), cols[5].parse().unwrap()];
        let mut stream = NvStream::new(start);
        for _ in 0..cols[2].parse().unwrap() {
            let mut block = *block.clone();
            let Parent::QuorumCertificate(qc) = &mut block.header.parent else {
                unreachable!()
            };
            qc.fields[2] = stream.expected_parent();
            stream
                .receive::<_, ()>(
                    Client {
                        block,
                        attachments: vec![],
                    },
                    &state,
                    &mut NoProof,
                    |_, _, _| panic!(),
                )
                .unwrap();
        }
        let mut session = stream.start_session(expected);
        let mut retained = vec![];
        let mut trace = vec![];
        for (j, &id) in ids[..ids.len() - 1].iter().enumerate() {
            let raw = &bodies[id];
            let NvInput::Transaction { hash, sent } = session
                .receive(&mut peer, |tx| {
                    assert_eq!(tx.strong_count(), 2);
                    let len = tx.as_bytes().len();
                    assert_eq!(&raw[raw.len() - len..], tx.as_bytes());
                    retained.push(tx);
                    !closed.contains(&j)
                })
                .unwrap()
            else {
                panic!("case {i}")
            };
            trace.push(format!("{}:{}", hex(&hash), u8::from(sent)));
        }
        assert_eq!(trace.join(","), cols[10].trim_matches('-'), "case {i}");
        let selected = indices(cols[9]);
        for (j, tx) in retained.iter().enumerate() {
            assert_eq!(
                tx.strong_count(),
                1 + usize::from(selected.contains(&j)),
                "case {i}"
            );
        }
        let label = match session.receive(&mut peer, |_| panic!("expected block")) {
            Err(NvInputError::Hardfork {
                incoming: [a, b],
                expected: [x, y],
            }) => format!("hardfork:{a}:{b}:{x}:{y}"),
            Err(NvInputError::Span(_)) => "span".to_owned(),
            Ok(NvInput::Block(replay)) => match replay.step::<_, ()>(
                |_, _, _| Err(NodeError::GossipRpc("request".into())),
                &state,
                &mut NoProof,
                |_, _, _| panic!("unconfirmed"),
            ) {
                Ok(ControlFlow::Break(ReplayOutcome::Received)) => "live".to_owned(),
                Ok(ControlFlow::Break(ReplayOutcome::Old)) => "old".to_owned(),
                Ok(ControlFlow::Break(ReplayOutcome::MissingAttachment(key))) => {
                    format!("missing:{}", hex(&key))
                }
                Err(NvStreamError::Node(NodeError::GossipRpc(s))) => s,
                _ => panic!("case {i}"),
            },
            Err(e) => panic!("case {i} {e:?}"),
            Ok(_) => panic!("case {i}"),
        };
        assert_eq!(label, cols[6], "case {i}");
        drop(session);
        assert!(retained.iter().all(|tx| tx.strong_count() == 1));
        assert_eq!(
            stream.pending(),
            cols[7].parse::<usize>().unwrap(),
            "case {i}"
        );
        assert_eq!(stream.last_send_round(), start);
        count += 1;
    }
    worker.join().unwrap();
    assert_eq!(count, 191);
}

#[test]
fn decoder_tag_and_prefix_boundaries() {
    let frames = PREFIXES
        .lines()
        .map(|line| bytes(line.split_once('\t').unwrap().0));
    let (mut peer, worker) = connect(frames);
    let mut stream = NvStream::new(41);
    let mut session = stream.start_session([3, 11]);
    let mut count = 0;
    for (i, line) in PREFIXES.lines().enumerate() {
        let (_, expected) = line.split_once('\t').unwrap();
        let label = match session.receive(&mut peer, |_| true) {
            Ok(NvInput::Block(_)) => "block".into(),
            Ok(NvInput::Transaction { .. }) => "tx".into(),
            Err(NvInputError::Frame(TcpError::BincodeDecode(error))) => {
                use node_runtime::bincode_fork::DecodeError;
                match error {
                    DecodeError::UnexpectedEnd { additional } => format!("0:{additional}"),
                    DecodeError::InvalidIntegerType { expected, found } => {
                        format!("3:{}:{}", expected.as_raw(), found.as_raw())
                    }
                    DecodeError::UnexpectedVariant {
                        type_name, found, ..
                    } => format!("5:{found}:{type_name}"),
                    other => other.tag().to_string(),
                }
            }
            Err(e) => panic!("case {i} {e:?}"),
        };
        assert_eq!(label, expected, "case {i}");
        count += 1;
    }
    worker.join().unwrap();
    assert_eq!(count, 556);
}

#[test]
fn session_ceiling_precedes_body_read_and_decompression() {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let mut peer = FramedTcpStream::new(socket, 11_000_000, 11_000_000).unwrap();
    let mut stream = NvStream::new(41);
    let mut session = stream.start_session([3, 11]);
    server.write_all(&[0, 0, 0, 4, 1]).unwrap();
    server.write_all(&10_000_001u32.to_le_bytes()).unwrap();
    server.write_all(&10_000_001u32.to_be_bytes()).unwrap();
    server.write_all(&[0]).unwrap();
    drop(server);
    assert!(matches!(
        session.receive(&mut peer, |_| panic!()),
        Err(NvInputError::Frame(TcpError::Lz4(_)))
    ));
    assert!(matches!(
        session.receive(&mut peer, |_| panic!()),
        Err(NvInputError::Frame(TcpError::OverLimit {
            payload_len: 10_000_001,
            maximum: 10_000_000
        }))
    ));
}

fn retain(session: &mut NvSession<'_>, index: u64) -> SharedStreamMsg {
    let mut owner = None;
    assert!(matches!(
        session.accept(ReplayPayload::Tx(index.to_le_bytes().to_vec()), |tx| {
            owner = Some(tx);
            false
        }),
        Ok(NvInput::Transaction { sent: false, .. })
    ));
    owner.unwrap()
}

#[test]
fn replacement_does_not_refresh_the_hundred_thousand_key_fifo() {
    let mut stream = NvStream::new(41);
    let mut session = stream.start_session([3, 11]);
    let first = retain(&mut session, 0);
    let second = retain(&mut session, 1);
    for i in 2..100_000 {
        drop(retain(&mut session, i));
    }
    assert_eq!(first.strong_count(), 2);
    let replacement = retain(&mut session, 0);
    assert_eq!(first.strong_count(), 1);
    assert_eq!(replacement.strong_count(), 2);
    assert_eq!(second.strong_count(), 2);
    drop(retain(&mut session, 100_000));
    assert_eq!(replacement.strong_count(), 1);
    assert_eq!(second.strong_count(), 2);
    drop(session);
    assert_eq!(second.strong_count(), 1);
}

#[path = "nv_session/channel.rs"]
mod channel;
