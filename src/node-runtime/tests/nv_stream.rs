//! #115 NV receiver, 0x5a897e0 through 0x5a81650 and 0x4facd10.
use node_runtime::{
    NodeError,
    gossip_rpc::{
        decode_client_blocks,
        wire::{Client, replay_parent_projection},
    },
    peer_sync::{
        ClientBatchError, ExecutionWait, NvExecution, NvExecutionUpdate, NvProposers, NvStream,
        NvStreamError, NvStreamIo, verify_client_batch,
    },
};
use node115_base::time::NaiveDateTime;
use node115_certificate_caller::Decision;
use node115_nested_certificate_decision::{
    Context,
    digest::digest,
    history::{Rounds, StakeHistory},
    sigmap::{Address, Signature},
    signer::{SignaturePrimitives, VoteFrame},
    stake::{StakeMap, StakeSet},
};
use std::{sync::Mutex, time::Duration};

const ADDRESS: Address = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
];

struct Votes(bool);
impl SignaturePrimitives for Votes {
    fn digest(&self, variant: u64, frame: &VoteFrame) -> [u8; 32] {
        assert_eq!(variant, 1);
        digest(frame)
    }
    fn recover(&self, signature: &Signature, _: &[u8; 32]) -> Option<Address> {
        assert_eq!(signature[0], 90);
        self.0.then_some(ADDRESS)
    }
}

struct Driver<'a> {
    state: &'a Mutex<NvExecution<NvProposers>>,
    stop: &'a str,
    times: Vec<u64>,
    settings: Vec<Option<f64>>,
    sample: usize,
    delays: usize,
    ticks: usize,
    last: u64,
    sent: usize,
    events: Vec<String>,
    input: &'a [Client],
}

impl NvStreamIo for Driver<'_> {
    fn now(&mut self) -> NaiveDateTime {
        assert!(self.state.try_lock().is_ok());
        let t = self.times[self.sample.min(self.times.len() - 1)];
        self.sample += 1;
        "1970-01-01T00:00:00".parse::<NaiveDateTime>().unwrap() + Duration::from_nanos(t)
    }
    fn closed(&mut self) -> bool {
        self.stop == "closed" || (self.stop == "close" && self.ticks >= self.delays)
    }
    fn override_fraction(&mut self) -> Option<f64> {
        assert!(self.state.try_lock().is_ok());
        self.events.push("setting".into());
        self.settings[self.ticks.min(self.settings.len() - 1)]
    }
    fn warn(&mut self, wait: ExecutionWait) {
        assert!(self.state.try_lock().is_ok());
        self.events.push(format!(
            "warn:{}:{}:{}:{}",
            wait.committed_round, wait.final_until, wait.last_send_round, wait.batch_len
        ));
    }
    fn wait(&mut self, d: Duration) {
        assert_eq!(d, Duration::from_millis(10));
        self.events.push("sleep".into());
        self.ticks += 1;
        assert!(self.ticks <= self.delays);
        if self.ticks >= self.delays && self.stop != "close" {
            self.state
                .try_lock()
                .unwrap()
                .apply_update(&NvExecutionUpdate {
                    execution: u64::MAX,
                    ..Default::default()
                });
        }
    }
    fn send(&mut self, client: Client) -> bool {
        assert!(self.state.try_lock().is_ok());
        assert_eq!(self.input[self.sent], client);
        if self.stop == format!("after{}", self.sent) {
            return false;
        }
        self.events.push(format!("send:{}", self.last));
        self.last = replay_parent_projection(&client.block.header.parent).successor;
        self.sent += 1;
        true
    }
}

fn number(field: &str) -> u64 {
    field.parse().unwrap()
}

#[test]
fn execution_delay_override_and_partial_delivery_match_node() {
    let table = include_str!(
        "../../../research/work-items/RE-012-node115-gossip-nv-delivery/decisions.tsv"
    );
    let bodies: Vec<_> =
        include_str!("../../../research/work-items/RE-012-node115-gossip-nv-delivery/bodies.tsv")
            .lines()
            .map(|line| {
                let bytes: Vec<u8> = (0..line.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                    .collect();
                decode_client_blocks(&bytes, 10_000_000).unwrap().unwrap()
            })
            .collect();
    let mut count = 0;
    for (i, line) in table.lines().skip(1).enumerate() {
        let c: Vec<_> = line.split('\t').collect();
        let rows = &bodies[number(c[0]) as usize];
        let start = number(c[1]);
        let stakes = StakeSet {
            stakes: StakeMap::tree([(ADDRESS, 123)]),
            validators: [ADDRESS].into(),
            validator_count: 1,
        };
        let state = Mutex::new(NvExecution {
            history: StakeHistory::new(Rounds::tree([(0, stakes)]), number(c[2]), number(c[3]), 0),
            context: Context {
                pair: [3, 11],
                quorum_fraction_bits: number(c[4]),
            },
            proposers: NvProposers::default(),
        });
        let stop = c[6];
        let mut io = Driver {
            state: &state,
            input: rows,
            stop,
            settings: c[5]
                .split(',')
                .map(|v| (v != "-").then(|| f64::from_bits(number(v))))
                .collect(),
            times: c[8].split(',').map(number).collect(),
            delays: number(c[7]) as usize,
            sample: 0,
            ticks: 0,
            last: start,
            sent: 0,
            events: Vec::new(),
        };
        let mut stream = NvStream::new(start);
        let mut tag = 68;
        for row in rows {
            let result = stream.receive(row.clone(), &state, &mut io, |batch, last, snapshot| {
                assert!(state.try_lock().is_err());
                assert_eq!(batch, rows);
                verify_client_batch(
                    batch,
                    last,
                    &snapshot.context,
                    &snapshot.history,
                    &Votes(stop != "vote"),
                    |_, sig, _| {
                        if stop == format!("sig{}", sig[0]) {
                            Err(1)
                        } else {
                            Ok(())
                        }
                    },
                )
            });
            let error = match result {
                Ok(n) => {
                    assert_eq!(io.sent, n);
                    continue;
                }
                Err(error) => error,
            };
            tag = match error {
                NvStreamError::Node(e @ NodeError::ClientBlockParentRound { found, .. }) => {
                    assert_eq!(
                        e.to_string(),
                        format!("Client block invalid parent round: {found}")
                    );
                    io.events.push(format!("parent:{found}"));
                    48
                }
                NvStreamError::Node(NodeError::Gossip(message)) => {
                    assert_eq!(message, "Too many unconfirmed blocks");
                    46
                }
                NvStreamError::Node(e @ NodeError::NvStreamClientBlockSend(_)) => {
                    assert_eq!(e.to_string(), "Could not send client block");
                    57
                }
                NvStreamError::Verification(e) => {
                    if !io.events.is_empty() {
                        io.events.push("rejected".into());
                    }
                    match e {
                        ClientBatchError::SignedBlock(tag)
                        | ClientBatchError::CommitProof(Decision::FrontRejected(tag)) => tag,
                        ClientBatchError::CommitProof(d) => d.raw_tag().unwrap(),
                        other => panic!("case {i}: {other:?}"),
                    }
                }
                other => panic!("case {i}: {other:?}"),
            };
            break;
        }
        let observed = [
            u64::from(tag),
            stream.pending() as u64,
            stream.last_send_round(),
            state.lock().unwrap().context.quorum_fraction_bits,
            io.sent as u64,
        ];
        let expected = [
            number(c[10]),
            number(c[11]),
            number(c[12]),
            number(c[13]),
            number(c[14]),
        ];
        assert_eq!(observed, expected, "case {i}");
        assert_eq!(io.events.join(","), c[15], "case {i}");
        assert_eq!(stream.last_send_round(), io.last);
        count += 1;
    }
    assert_eq!(count, 632);
}
