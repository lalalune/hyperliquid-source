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
