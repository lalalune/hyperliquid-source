//! #115 0x5a82670. The response pages and the incoming live Block are
//! supplied separately to the reconstruction. Only the last row is live.
//! INFERRED #115 RE-012-peer-ingress. Connect the saved receiver schedules
//! to the current bootstrap fixtures and reconstructed execution queue.
#[path = "nv_bootstrap/mempool.rs"]
mod mempool;
#[path = "nv_bootstrap/reconnect.rs"]
mod reconnect;
#[cfg(unix)]
#[path = "nv_bootstrap/worker.rs"]
mod worker;

use node_runtime::{
    NodeError,
    gossip_rpc::{
        decode_client_blocks, query_bootstrap_blocks,
        wire::{Client, replay_parent_projection},
    },
    net_utils::{GossipRpcRequest, TcpListener},
    peer_sync::{
        BootstrapReply, ClientBatchError, ExecutionWait, NvExecution, NvStream, NvStreamError,
        NvStreamIo, ReplayOutcome, verify_client_batch,
    },
};
use node115_base::time::NaiveDateTime;
use node115_nested_certificate_decision::{
    Context,
    digest::digest,
    history::{Rounds, StakeHistory},
    sigmap::{Address, Signature},
    signer::{SignaturePrimitives, VoteFrame},
    stake::{StakeMap, StakeSet},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    ops::ControlFlow,
    sync::Mutex,
    time::Duration,
};

struct Votes(Address);
impl SignaturePrimitives for Votes {
    fn digest(&self, variant: u64, frame: &VoteFrame) -> [u8; 32] {
        assert_eq!(variant, 1);
        digest(frame)
    }
    fn recover(&self, signature: &Signature, _: &[u8; 32]) -> Option<Address> {
        assert_eq!(signature[0], 90);
        Some(self.0)
    }
}

#[derive(Default)]
struct Sink<'a> {
    stop: &'a str,
    sent: Vec<Client>,
    replay: Option<node_runtime::peer_sync::ReplaySender>,
    disconnected: Option<u8>,
    lost: u64,
    transactions: usize,
}

impl NvStreamIo for Sink<'_> {
    fn now(&mut self) -> NaiveDateTime {
        NaiveDateTime::MIN
    }
    fn closed(&mut self) -> bool {
        self.stop == "closed"
    }
    fn override_fraction(&mut self) -> Option<f64> {
        None
    }
    fn warn(&mut self, _: ExecutionWait) {
        panic!("unexpected execution warning")
    }
    fn wait(&mut self, _: Duration) {
        panic!("execution history already available")
    }
    fn send(&mut self, row: Client) -> bool {
        if let Some(replay) = &self.replay {
            return replay.send(row);
        }
        self.sent.push(row);
        true
    }
}

fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|v| format!("{v:02x}")).collect()
}

fn number(s: &str) -> usize {
    s.parse().unwrap()
}
fn indices(s: &str) -> Vec<usize> {
    s.split(',').filter(|x| *x != "-").map(number).collect()
}

fn label(error: NvStreamError<u8>) -> String {
    use NvStreamError::{Node, Verification};
    match error {
        Node(e @ NodeError::QueryClientBlockRange { first, last }) => {
            assert_eq!(
                e.to_string(),
                format!("Could not query client block range {first}-{last}")
            );
            format!("peer:{first}:{last}")
        }
        Node(NodeError::GossipRpc(s)) if s == "request failed" => "47".into(),
        Node(NodeError::GossipRpc(s)) if s == "stop at descriptor" => "request".into(),
        Node(NodeError::ClientBlockParentRound { found, .. }) => format!("parent:{found}"),
        Node(NodeError::NvStreamClientBlockSend(_)) => "57".into(),
        Node(NodeError::Gossip(s)) if s == "Too many unconfirmed blocks" => "full".into(),
        Node(NodeError::Gossip(s)) if s == "bootstrap query timeout: expired" => "timeout".into(),
        Node(NodeError::Gossip(s)) => {
            let (observed, target) = s
                .strip_prefix("bootstrap ended at round ")
                .unwrap()
                .strip_suffix(", is peer malicious?")
                .unwrap()
                .split_once(" instead of ")
                .unwrap();
            format!("mismatch:{observed}:{target}")
        }
        Verification(ClientBatchError::SignedBlock(tag)) => tag.to_string(),
        other => panic!("{other:?}"),
    }
}

fn bootstrap_fixtures() -> impl Iterator<Item = Vec<Client>> {
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-bootstrap/bodies.tsv")
        .lines()
        .map(|line| {
            let data: Vec<_> = (0..line.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                .collect();
            decode_client_blocks(&data, 10_000_000).unwrap().unwrap()
        })
}

fn verifier_state(address: Address) -> Mutex<NvExecution<()>> {
    let stakes = StakeSet {
        stakes: StakeMap::tree([(address, 123)]),
        validators: [address].into(),
        validator_count: 1,
    };
    Mutex::new(NvExecution {
        history: StakeHistory::new(Rounds::tree([(0, stakes)]), 0, 0, 0),
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.7f64.to_bits(),
        },
        proposers: (),
    })
}

const TABLE: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-bootstrap/decisions.tsv");

use verifier_state as execution;

fn bodies() -> Vec<Vec<Client>> {
    bootstrap_fixtures().collect()
}

#[test]
fn replay_gap_resumes_each_row_and_checks_the_actual_receiver() {
    let bodies = bodies();
    let mut count = 0;
    for (i, line) in TABLE.lines().skip(1).enumerate() {
        let c: Vec<_> = line.split('\t').collect();
        let rows = &bodies[number(c[0])];
        let incoming = rows.last().unwrap();
        let address = incoming.block.header.address;
        let state = verifier_state(address);
        let mut stream = NvStream::new(c[1].parse().unwrap());
        let mut io = Sink {
            stop: c[5],
            ..Sink::default()
        };
        let mut cursor = number(c[2]);
        for row in &rows[..cursor] {
            stream
                .receive::<_, u8>(row.clone(), &state, &mut io, |_, _, _| {
                    panic!("unconfirmed prefix")
                })
                .unwrap();
        }
        let mut lookups = vec![];
        let mut replies = c[3].split(',').filter(|x| *x != "-");
        let mut queries = vec![];
        let mut resumes = 0;
        let replay = stream.replay_block(
            Box::new(incoming.block.clone()),
            (c[4] == "present").then(|| incoming.attachments.clone()),
            |hash| {
                lookups.push(hex(hash));
                incoming
                    .attachments
                    .iter()
                    .take(number(c[4]))
                    .find(|a| a.hash == *hash)
                    .map(|a| a.bytes.clone())
            },
        );
        let result = match replay {
            Err(exit) => {
                assert_eq!(exit.first, c[1].parse::<u64>().unwrap() + 1);
                assert!(exit.target - exit.first > 30_000);
                "span".into()
            }
            Ok(mut replay) => loop {
                let next = replay.step(
                    |first, last, budget| {
                        assert_eq!(budget, Duration::from_secs(300));
                        assert!(state.try_lock().is_ok());
                        queries.push(format!("{first}:{last}"));
                        Ok(match replies.next() {
                            Some("peer" | "other") => BootstrapReply::Rejected,
                            Some("rpc") => {
                                return Err(NodeError::GossipRpc("request failed".into()));
                            }
                            Some("timeout") => BootstrapReply::Timeout("expired".into()),
                            None => return Err(NodeError::GossipRpc("stop at descriptor".into())),
                            Some(n) => {
                                let start = cursor;
                                cursor += number(n);
                                assert!(cursor < rows.len());
                                BootstrapReply::Blocks(rows[start..cursor].to_vec())
                            }
                        })
                    },
                    &state,
                    &mut io,
                    |batch, last, snapshot| {
                        assert!(state.try_lock().is_err());
                        assert_eq!(batch, &rows[..batch.len()], "case {i}");
                        verify_client_batch(
                            batch,
                            last,
                            &snapshot.context,
                            &snapshot.history,
                            &Votes(address),
                            |_, sig, _| {
                                if c[5] == format!("sig{}", sig[0]) {
                                    Err(1u8)
                                } else {
                                    Ok(())
                                }
                            },
                        )
                    },
                );
                match next {
                    Ok(ControlFlow::Continue(again)) => {
                        resumes += 1;
                        replay = again;
                    }
                    Ok(ControlFlow::Break(ReplayOutcome::Received)) => break "live".into(),
                    Ok(ControlFlow::Break(ReplayOutcome::Old)) => break "old".into(),
                    Ok(ControlFlow::Break(ReplayOutcome::MissingAttachment(hash))) => {
                        break format!("missing:{}", hex(&hash));
                    }
                    Err(e) => break label(e),
                }
            },
        };
        assert_eq!(result, c[6], "case {i}");
        assert_eq!(queries.join(","), c[7].trim_matches('-'), "case {i}");
        // Each non-terminal exhausted page also returns to the Rust caller.
        assert_eq!(
            resumes,
            number(c[8]) + queries.len().saturating_sub(1),
            "case {i}"
        );
        let sent: Vec<_> = indices(c[9]).iter().map(|&j| rows[j].clone()).collect();
        assert_eq!(io.sent, sent, "case {i}");
        let retained = indices(c[10]);
        let last = c[11].parse::<u64>().unwrap();
        assert_eq!(stream.pending(), retained.len(), "case {i}");
        assert_eq!(stream.last_send_round(), last, "case {i}");
        assert_eq!(
            stream.expected_parent(),
            retained.last().map_or(last, |&j| replay_parent_projection(
                &rows[j].block.header.parent
            )
            .successor),
            "case {i}"
        );
        assert_eq!(lookups.join(","), c[12].trim_matches('-'), "case {i}");
        count += 1;
    }
    assert_eq!(count, 793);
}

#[test]
fn completed_peer_refusal_and_unrelated_replies_differ_from_corruption() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let worker = std::thread::spawn(move || {
        for body in [&[0u8, 1, 4][..], &[1, 0], &[2, 0], &[1, 2], &[0, 0, 0]] {
            let (mut stream, _) = listener.accept().unwrap();
            assert_eq!(
                stream
                    .recv_limited_bincode::<GossipRpcRequest>(1000)
                    .unwrap(),
                GossipRpcRequest::ClientBlocks {
                    start_height: 101,
                    end_height: 200
                }
            );
            stream.send_bytes(body, None, None).unwrap();
        }
    });
    let query = || query_bootstrap_blocks(addr, 101, 200, Duration::from_secs(300));
    for _ in 0..3 {
        assert!(matches!(query(), Ok(BootstrapReply::Rejected)));
    }
    assert!(matches!(query(), Err(NodeError::GossipRpc(_))));
    assert!(matches!(query(),Ok(BootstrapReply::Blocks(rows)) if rows.is_empty()));
    worker.join().unwrap();
    assert!(matches!(
        query_bootstrap_blocks(addr, 101, 200, Duration::ZERO),
        Ok(BootstrapReply::Timeout(_))
    ));
}

#[test]
fn reconnect_requeries_from_last_publication() {
    use node_runtime::{gossip_rpc::wire::ReplayPayload, peer_sync::NvInput};

    // Body 0 publishes 42. Body 2 supplies a pending successor of 46
    // and a live block whose parent is 46.
    let published = bootstrap_fixtures().next().unwrap().pop().unwrap();
    let rows = bootstrap_fixtures().nth(2).unwrap();
    let address = published.block.header.address;
    let state = verifier_state(address);
    let mut sink = Sink {
        stop: "ok",
        ..Sink::default()
    };
    let mut stream = NvStream::new(41);
    stream
        .receive(
            published.clone(),
            &state,
            &mut sink,
            |batch, last, snapshot| {
                verify_client_batch(
                    batch,
                    last,
                    &snapshot.context,
                    &snapshot.history,
                    &Votes(address),
                    |_, _, _| Ok::<_, u8>(()),
                )
            },
        )
        .unwrap();
    stream
        .receive::<_, u8>(rows[1].clone(), &state, &mut sink, |_, _, _| {
            panic!("unconfirmed")
        })
        .unwrap();
    assert_eq!(
        (stream.last_send_round(), stream.expected_parent()),
        (42, 46)
    );

    // #115 0x5a860fa clears the pending count. The next gap starts at
    // the saved send round plus one (0x5a87617, 0x5a88165).
    let mut session = stream.start_session([3, 11]);
    let payload = ReplayPayload::Block {
        block: Box::new(rows[2].block.clone()),
        attachments: Some(rows[2].attachments.clone()),
    };
    let NvInput::Block(replay) = session.accept(payload, |_| panic!("transaction")).unwrap() else {
        panic!("expected block")
    };
    let result = replay.step::<_, u8>(
        |first, last, _| {
            assert_eq!((first, last), (43, 46));
            Ok(BootstrapReply::Rejected)
        },
        &state,
        &mut sink,
        |_, _, _| panic!("live block cannot bypass the gap"),
    );
    assert!(matches!(
        result,
        Err(NvStreamError::Node(NodeError::QueryClientBlockRange {
            first: 43,
            last: 46
        }))
    ));
    assert_eq!(sink.sent, [published]);
}
