//! Run the same retained gossip bytes through consensus with real recovery.
use hl_node::gossip::verify_client_batch;
use node_runtime::{gossip_rpc::decode_client_blocks, peer_sync::ClientBatchError};
use node115_consensus::{
    BlockAdmissionError, BlockProposerProvider, Context, StakeSetProvider,
    nested_certificate::stake::{StakeMap, StakeSet},
};

#[cfg(unix)]
#[path = "gossip_batch/worker.rs"]
mod worker;

struct Execution(Option<StakeSet>);
impl StakeSetProvider for Execution {
    fn stake_set(&self, _: &Context, round: u64) -> Option<&StakeSet> {
        assert_eq!(round, 5);
        self.0.as_ref()
    }
}
impl BlockProposerProvider for Execution {
    type Error = ();
    fn proposer_for_block(&self, _: u64, _: u64) -> Result<[u8; 20], Self::Error> {
        panic!("invalid signatures stop before proposer selection")
    }
}

#[test]
fn retained_batch_requires_the_local_stake_set_and_authentic_signature() {
    let cases =
        include_str!("../../../research/work-items/RE-012-node115-gossip-client-batch/cases.tsv");
    let sample = cases.lines().nth(1).unwrap().split('\t').nth(2).unwrap();
    let bytes: Vec<u8> = (0..sample.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sample[i..i + 2], 16).unwrap())
        .collect();
    let clients = decode_client_blocks(&bytes, 10_000_000).unwrap().unwrap();
    let ctx = Context {
        pair: [3, 11],
        quorum_fraction_bits: 0.5f64.to_bits(),
    };
    let mut execution = Execution(None);
    assert_eq!(
        verify_client_batch(&clients, 41, &ctx, &execution, &execution),
        Err(ClientBatchError::SignedBlock(
            BlockAdmissionError::MissingStakeSet { round: 5 }
        ))
    );
    let proposer = clients[0].block.header.address;
    execution.0 = Some(StakeSet {
        stakes: StakeMap::tree([(proposer, 100)]),
        validators: [proposer].into(),
        validator_count: 1,
    });
    assert_eq!(
        verify_client_batch(&clients, 41, &ctx, &execution, &execution),
        Err(ClientBatchError::SignedBlock(
            BlockAdmissionError::InvalidSigner
        ))
    );

    use hl_node::gossip::{BatchProposers, verify_execution_batch};
    use node_runtime::peer_sync::NvExecution;
    use node115_consensus::nested_certificate::history::{Rounds, StakeHistory};
    let state = NvExecution {
        context: ctx,
        history: StakeHistory::new(Rounds::tree([(0, execution.0.unwrap())]), 0, 0, 0),
        proposers: BatchProposers::default(),
    };
    // Missing jailed history must not mask the earlier signer failure.
    assert_eq!(
        verify_execution_batch(&clients, 41, &state),
        Err(ClientBatchError::SignedBlock(
            BlockAdmissionError::InvalidSigner
        ))
    );
}

#[test]
fn proof_bearing_rpc_batch_fails_before_first_publication() {
    use hl_node::gossip::{receive_client, replay_step};
    use node_runtime::{
        gossip_rpc::{GossipRpc, query_client_blocks, wire::Client},
        net_utils::{GossipRpcRequest, TcpListener},
        peer_sync::{ExecutionWait, NvExecution, NvStream, NvStreamError, NvStreamIo},
    };
    use node115_base::time::NaiveDateTime;
    use node115_consensus::nested_certificate::history::{Rounds, StakeHistory};
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Mutex,
        time::Duration,
    };

    struct Receiver;
    impl NvStreamIo for Receiver {
        fn now(&mut self) -> NaiveDateTime {
            NaiveDateTime::MIN
        }
        fn closed(&mut self) -> bool {
            false
        }
        fn override_fraction(&mut self) -> Option<f64> {
            Some(0.25)
        }
        fn warn(&mut self, _: ExecutionWait) {
            panic!("batch ready")
        }
        fn wait(&mut self, _: Duration) {
            panic!("batch ready")
        }
        fn send(&mut self, _: Client) -> bool {
            panic!("batch did not pass admission")
        }
    }
    let cases =
        include_str!("../../../research/work-items/RE-012-node115-gossip-client-batch/cases.tsv");
    let sample = cases.lines().nth(2).unwrap().split('\t').nth(2).unwrap();
    let bytes: Vec<u8> = (0..sample.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&sample[i..i + 2], 16).unwrap())
        .collect();
    let mut server = GossipRpc::default();
    for row in decode_client_blocks(&bytes, 10_000_000).unwrap().unwrap() {
        server.retain_client(row);
    }
    let (base, last) = server.cached_rounds().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
        unreachable!()
    };
    let worker = std::thread::spawn(move || server.serve_one(&listener).unwrap());
    let mut clients = query_client_blocks(address, base + 1, last)
        .unwrap()
        .unwrap()
        .into_iter();
    worker.join().unwrap();
    let first = clients.next().unwrap();
    let proposer = first.block.header.address;
    let stakes = StakeSet {
        stakes: StakeMap::tree([(proposer, 1)]),
        validators: [proposer].into(),
        validator_count: 1,
    };
    let state = Mutex::new(NvExecution {
        history: StakeHistory::new(Rounds::tree([(0, stakes)]), 0, 0, 0),
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0.7f64.to_bits(),
        },
        proposers: Execution(None),
    });
    let mut stream = NvStream::new(base);
    let live = clients.next().unwrap();
    assert_eq!(
        receive_client(&mut stream, first.clone(), &state, &mut Receiver),
        Ok(0)
    );
    assert_eq!(stream.pending(), 1);
    assert_eq!(
        receive_client(&mut stream, live.clone(), &state, &mut Receiver),
        Err(NvStreamError::Verification(ClientBatchError::SignedBlock(
            BlockAdmissionError::InvalidSigner
        )))
    );
    assert_eq!(stream.pending(), 0);
    assert_eq!(stream.last_send_round(), base);
    assert_eq!(
        state.lock().unwrap().context.quorum_fraction_bits,
        0.25f64.to_bits()
    );

    // Re-enter at the live Block with its parent missing. Bootstrap can
    // fetch that parent, but the same signer check must still reject both.
    use node_runtime::{gossip_rpc::wire::ReplayPayload, peer_sync::NvInput};
    for explicit in [true, false] {
        let mut peer = GossipRpc::default();
        peer.retain_client(first.clone());
        let (_, parent) = peer.cached_rounds().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let worker = std::thread::spawn(move || peer.serve_one(&listener).unwrap());
        let mut session = stream.start_session([3, 11]);
        if !explicit {
            // A closed transaction sink must still leave the cache populated.
            assert!(!live.attachments.is_empty());
            for row in &live.attachments {
                let result = session
                    .accept(ReplayPayload::Tx(row.bytes.clone()), |_| false)
                    .unwrap();
                assert!(matches!(result,NvInput::Transaction{hash,sent:false} if hash==row.hash));
            }
        }
        let NvInput::Block(replay) = session
            .accept(
                ReplayPayload::Block {
                    block: Box::new(live.block.clone()),
                    attachments: explicit.then(|| live.attachments.clone()),
                },
                |_| panic!("block"),
            )
            .unwrap()
        else {
            panic!("block")
        };
        let again = replay_step(replay, address, &state, &mut Receiver)
            .unwrap()
            .continue_value()
            .unwrap();
        assert_eq!(
            worker.join().unwrap(),
            GossipRpcRequest::ClientBlocks {
                start_height: base + 1,
                end_height: parent,
            }
        );
        assert!(matches!(
            replay_step(again, address, &state, &mut Receiver),
            Err(NvStreamError::Verification(ClientBatchError::SignedBlock(
                BlockAdmissionError::InvalidSigner
            )))
        ));
        drop(session);
        assert_eq!((stream.pending(), stream.last_send_round()), (0, base));
    }
}

#[test]
fn batch_schedule_uses_execution_history_in_lookup_order() {
    use hl_node::gossip::{BatchProposers, BatchSchedule};
    use node_runtime::peer_sync::NvExecution;
    use node115_consensus::{
        ProposerError::{InvalidSnapshot, MissingHistory},
        nested_certificate::history::{Rounds, StakeHistory},
        stake_predicate::Row,
    };
    let mut state = NvExecution {
        context: Context {
            pair: [3, 11],
            quorum_fraction_bits: 0,
        },
        history: StakeHistory::new(Rounds::tree([]), 0, 0, 0),
        proposers: BatchProposers::default(),
    };
    for jailed_present in [false, true] {
        if jailed_present {
            state.proposers.jailed.insert(0, vec![]);
        }
        state.history.warnings.set(0);
        let result = BatchSchedule(&state).proposer_for_block(7, 2000);
        println!(
            "jailed_present={jailed_present} result={result:?} warnings={}",
            state.history.warnings.get()
        );
        assert_eq!(result, Err(MissingHistory));
        assert_eq!(
            state.history.warnings.get(),
            if jailed_present { 2 } else { 1 }
        );
    }

    let a = [1; 20];
    let b = [2; 20];
    let set = |stakes, validators: Vec<_>| StakeSet {
        stakes,
        validator_count: validators.len() as u64,
        validators: validators.into_iter().collect(),
    };
    let ring = StakeMap::ring(
        vec![Row { key: b, weight: 1 }, Row { key: a, weight: 1 }],
        1,
        2,
    )
    .unwrap();
    state.history.rounds = Rounds::tree([
        (0, set(StakeMap::tree([(a, 1)]), vec![a])),
        (1800, set(ring, vec![a, b])),
    ]);
    state.proposers.jailed.insert(0, vec![b]);
    state.proposers.jailed.insert(1800, vec![a]);
    state.history.warnings.set(u64::MAX);
    assert_eq!(BatchSchedule(&state).proposer_for_block(7, 1999), Ok(a));
    assert_eq!(state.history.warnings.get(), u64::MAX);
    assert_eq!(BatchSchedule(&state).proposer_for_block(7, 2000), Ok(b));
    assert_eq!(state.history.warnings.get(), 1);

    // A later jailed base delays only that lookup's change of snapshot.
    state.proposers.jailed_base = 1;
    assert_eq!(BatchSchedule(&state).proposer_for_block(7, 2000), Ok(a));
    assert_eq!(BatchSchedule(&state).proposer_for_block(7, 2001), Ok(b));

    state.history.rounds = Rounds::tree([(
        0,
        set(
            StakeMap::Ring {
                rows: vec![],
                head: 1,
                len: 1,
            },
            vec![],
        ),
    )]);
    assert_eq!(
        BatchSchedule(&state).proposer_for_block(7, 2000),
        Err(InvalidSnapshot)
    );
}

#[test]
fn batch_schedule_counts_live_zero_weight_rows_across_the_ring_seam() {
    use hl_node::gossip::{BatchProposers, BatchSchedule};
    use node_runtime::peer_sync::NvExecution;
    use node115_consensus::{
        nested_certificate::history::{Rounds, StakeHistory},
        stake_predicate::Row,
    };

    let [zero, a, b, spare] = [1, 2, 3, 4].map(|byte| [byte; 20]);
    let first = |len, jailed| {
        let row = |key, weight| Row { key, weight };
        let rows = vec![row(b, 3), row(spare, 9), row(zero, 0), row(a, 1)];
        let set = StakeSet {
            stakes: StakeMap::ring(rows, 2, len).unwrap(),
            validators: [zero, a, b, spare][..len].iter().copied().collect(),
            validator_count: len as u64,
        };
        let state = NvExecution {
            context: Context {
                pair: [3, 11],
                quorum_fraction_bits: 0,
            },
            history: StakeHistory::new(Rounds::tree([(0, set)]), 0, 0, 0),
            proposers: BatchProposers {
                jailed: [(0, jailed)].into(),
                ..Default::default()
            },
        };
        BatchSchedule(&state).proposer_for_block(0, 1)
    };

    // 0x595d8d5 skips events for zero weight but still advances the row
    // index at 0x595d779. B starts at 2/27, before A at 1/9.
    assert_eq!(first(3, vec![]), Ok(b));
    // Jailing the zero row removes its index. A now starts at zero.
    assert_eq!(first(3, vec![zero]), Ok(a));
    // Only extending the wrapped prefix makes the spare eligible (3/108).
    assert_eq!(first(4, vec![]), Ok(spare));
}
