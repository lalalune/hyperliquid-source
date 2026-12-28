//! Join the incoming worker to the outbound callbacks and gossip cache.
use chrono::NaiveDateTime;
use node_runtime::{
    SharedStreamMsg,
    connections::{ReplayConnections, ReplayEncodeError, ReplaySchedule},
    gossip_rpc::{
        GossipRpc,
        wire::{
            Attachment, Client, Parent, QuorumCertificate, ReplayPayload, TimeoutCertificate,
            admit_timestamp, decode_replay_payload_prefix,
        },
    },
    net_utils::gossip::BroadcastGroup,
    peer_sync::{
        AppliedBlock, ArchiveResponses, ConvertedBlock, ReplayDriver, ReplayInput, ReplayStep,
        ReplayWorker, ReplayWorkerError,
    },
    stream_msg::AbciTimingInput,
};
use serde::Deserialize;
use std::{
    net::Ipv4Addr,
    rc::{Rc, Weak},
    time::Duration,
};

#[path = "gossip_replay/bundles.rs"]
mod bundles;
#[path = "gossip_replay/inbox.rs"]
mod inbox;

const CASES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-replay-worker/pairs.jsonl");
const BODIES: &str =
    include_str!("../../../research/work-items/RE-012-node115-gossip-nv-session/bodies.tsv");

#[derive(Deserialize)]
struct Source(u8, u64, u64, Vec<u8>);
#[derive(Deserialize)]
struct Schedule(u64, Vec<Option<Source>>, u64, bool, bool, usize, bool);
#[derive(Deserialize, Debug)]
struct Expected {
    trace: String,
    cursor: Option<[u64; 2]>,
    mismatch: Option<[u64; 2]>,
    cache: Option<Vec<(u64, usize)>>,
    block: Option<(u64, u64, u64, u64, u32, u32, Vec<u8>)>,
    replica: Option<(u64, u8)>,
    archive: Option<u8>,
    wait: Option<(u64, u32)>,
}

fn client(source: &Source, index: usize) -> Client {
    let line = BODIES.lines().next().unwrap();
    let bytes: Vec<_> = (0..line.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
        .collect();
    let ReplayPayload::Block { mut block, .. } = decode_replay_payload_prefix(&bytes, 10_000_000)
        .result
        .unwrap()
    else {
        panic!()
    };
    let qc = QuorumCertificate {
        fields: [11, 23, source.1, 0, 0],
        hash: [0; 32],
        votes: vec![],
    };
    block.header.parent = match source.0 {
        0 => Parent::QuorumCertificate(qc),
        1 | 2 => Parent::Timeout {
            certificate: TimeoutCertificate {
                field: source.2,
                quorum_certificate: if source.0 == 1 {
                    qc.clone()
                } else {
                    QuorumCertificate {
                        fields: [51, 52, source.1.wrapping_add(1), 0, 0],
                        ..qc.clone()
                    }
                },
                votes: vec![],
            },
            quorum_certificate: (source.0 == 2).then_some(qc),
        },
        _ => panic!(),
    };
    block.header.hashes.clear();
    block.header.address = [index as u8 + 1; 20];
    block.header.timestamp =
        admit_timestamp(1_704_067_800 + index as i64, 1000 * index as u32).unwrap();
    Client {
        block: *block,
        attachments: source
            .3
            .iter()
            .enumerate()
            .map(|(j, &ok)| Attachment {
                hash: [17 + j as u8; 32],
                bytes: vec![j as u8, ok],
            })
            .collect(),
    }
}

struct Driver<'a> {
    relay: &'a mut ReplayConnections,
    responses: Weak<u64>,
    height: u64,
    index: usize,
    expected: &'a Expected,
    closed: bool,
    pause: bool,
    trace: String,
}

impl Driver<'_> {
    fn check(&self, b: &ConvertedBlock<u8>) {
        let (r, p, v, f, s, n, indices) = self.expected.block.as_ref().unwrap();
        assert_eq!(
            (
                b.round,
                b.parent_round,
                b.hardfork.version,
                b.hardfork.round
            ),
            (*r, *p, *v, *f)
        );
        assert_eq!(b.time.0.year_ordinal(), (2024, 1));
        assert_eq!(b.time.1.seconds_nanos(), (*s, *n));
        assert_eq!(b.proposer, [self.index as u8 + 1; 20]);
        assert_eq!(b.signed_action_bundles.len(), indices.len());
        for (b, &j) in b.signed_action_bundles.iter().zip(indices) {
            assert_eq!(b.key, [17 + j; 32]);
            assert_eq!(b.bundle, j);
        }
    }
}

impl ReplayDriver for Driver<'_> {
    type Bundle = u8;
    type Responses = Rc<u64>;

    fn relay(&mut self, payload: &ReplayPayload) -> Result<(), ReplayEncodeError> {
        self.relay.relay(
            payload,
            || NaiveDateTime::MIN,
            ReplaySchedule::default,
            || panic!(),
            |id, (_, wire)| {
                let raw = decode_replay_payload_prefix(wire.as_bytes(), 10_000_000);
                assert!(raw.remaining.is_empty());
                let actual = raw.result.unwrap();
                if let ReplayPayload::Block { block, .. } = payload
                    && id == 1
                {
                    assert_eq!(
                        actual,
                        ReplayPayload::Block {
                            block: block.clone(),
                            attachments: None
                        }
                    );
                } else {
                    assert_eq!(&actual, payload);
                }
                self.trace.push(if id == 0 { '0' } else { '1' });
                true
            },
        )
    }

    fn decode_bundle(&mut self, bytes: &[u8]) -> Option<u8> {
        if bytes[1] == 1 {
            self.trace.push('+');
            Some(bytes[0])
        } else {
            self.trace.push('-');
            None
        }
    }

    fn begin_block(&mut self) {
        self.trace.push('b');
    }
    fn apply(&mut self, b: &ConvertedBlock<u8>) -> AppliedBlock<Rc<u64>> {
        self.check(b);
        self.trace.push('A');
        self.height += 1;
        let responses = Rc::new(!self.height);
        self.responses = Rc::downgrade(&responses);
        AppliedBlock {
            height: self.height,
            responses,
            pause: self.pause,
            timing: AbciTimingInput {
                height: self.height,
                hardfork_version: 11,
                evm_block_num: 5,
                block_time: NaiveDateTime::MIN,
            },
        }
    }
    fn send_execution_state(&mut self) {
        self.trace.push('E');
    }
    fn fingerprint(&mut self, r: &Rc<u64>) -> [u8; 32] {
        assert_eq!(**r, !self.height);
        self.trace.push('H');
        [73; 32]
    }
    fn publish_replica(&mut self, b: &ConvertedBlock<u8>, height: u64, hash: Option<[u8; 32]>) {
        self.check(b);
        assert_eq!(
            self.expected.replica,
            Some((height, if hash.is_some() { 1 } else { 2 }))
        );
        if let Some(h) = hash {
            assert_eq!(h, [73; 32]);
        }
        self.trace.push('P');
    }
    fn archive(&mut self, b: &ConvertedBlock<u8>, height: u64, r: ArchiveResponses<'_, Rc<u64>>) {
        self.check(b);
        assert_eq!(height, self.height);
        let tag = match r {
            ArchiveResponses::Full(v) => {
                assert_eq!(**v, !height);
                0
            }
            ArchiveResponses::Hash(h) => {
                assert_eq!(h, [73; 32]);
                1
            }
            ArchiveResponses::Absent => 2,
        };
        assert_eq!(self.expected.archive, Some(tag));
        self.trace.push('R');
    }
    fn finish_block(&mut self, t: AbciTimingInput) {
        assert_eq!(
            self.responses.strong_count(),
            1,
            "responses must survive timing"
        );
        assert_eq!(t.height, self.height);
        self.trace.push('T');
    }
    fn send_slow(&mut self, b: ConvertedBlock<u8>) -> bool {
        assert_eq!(
            self.responses.strong_count(),
            0,
            "responses retained during slow send"
        );
        self.check(&b);
        if !self.closed {
            self.trace.push('S');
        }
        !self.closed
    }
    fn wait(&mut self, d: Duration) {
        assert_eq!(self.expected.wait, Some((d.as_secs(), d.subsec_nanos())));
        self.trace.push('W');
    }
}

#[test]
fn fast_worker_drives_both_relays_and_correct_cache_even_when_application_skips() {
    let mut count = 0;
    for line in CASES.lines() {
        let (Schedule(start, inputs, mut height, full, closed, _head, pause), expected): (
            Schedule,
            Vec<Expected>,
        ) = serde_json::from_str(line).unwrap();
        let mut worker = ReplayWorker::new(start, full);
        let mut rpc = GossipRpc::default();
        let mut relay = ReplayConnections::default();
        relay.register(0, Ipv4Addr::LOCALHOST, BroadcastGroup::Default, 3);
        relay.register(1, Ipv4Addr::LOCALHOST, BroadcastGroup::SplitClientBlocks, 3);
        for (i, row) in expected.iter().enumerate() {
            count += 1;
            let input = inputs[i].as_ref().map_or_else(
                || ReplayInput::Tx(SharedStreamMsg::from_bytes(vec![i as u8, 0, 251])),
                |s| ReplayInput::Block(Box::new(client(s, i))),
            );
            let mut driver = Driver {
                relay: &mut relay,
                responses: Weak::new(),
                height,
                index: i,
                expected: row,
                closed,
                pause,
                trace: String::new(),
            };
            let before = (
                worker.expected_parent(),
                worker.last_converted_round(),
                rpc.cached_rounds(),
            );
            let result = worker.receive(input, &mut rpc, &mut driver);
            if let Some([expected, observed]) = row.mismatch {
                assert_eq!(
                    result,
                    Err(ReplayWorkerError::Parent { expected, observed })
                );
                assert_eq!(
                    (
                        worker.expected_parent(),
                        worker.last_converted_round(),
                        rpc.cached_rounds()
                    ),
                    before
                );
                assert!(driver.trace.is_empty());
                break;
            }
            let outcome = if let Some((height, _)) = row.replica {
                ReplayStep::Applied { height }
            } else if row.trace == "1" {
                ReplayStep::Transaction
            } else {
                ReplayStep::EmptySkipped
            };
            assert_eq!(result, Ok(outcome));
            let events = row.trace.replace(['C', 'd', 'K'], "").replace('c', "b");
            assert_eq!(driver.trace, events);
            height = driver.height;
            assert_eq!(
                row.cursor,
                Some([worker.expected_parent(), worker.last_converted_round()])
            );
            let slots = row.cache.as_ref().unwrap();
            let bounds = slots
                .first()
                .map(|(_, first)| (inputs[*first].as_ref().unwrap().1, slots.last().unwrap().0));
            assert_eq!(rpc.cached_rounds(), bounds);
        }
    }
    assert_eq!(count, 503);
}
