use std::time::Duration;

use node_runtime::{
    connections::ReplayEncodeError,
    gossip_rpc::{
        GossipRpc,
        wire::{
            AdmittedTimestamp, Attachment, Block, Client, Header, Parent, QuorumCertificate,
            ReplayPayload, Signature,
        },
    },
    peer_sync::{
        AppliedBlock, ArchiveResponses, ConvertedBlock, ReplayDriver, ReplayInput, ReplayWorker,
        ReplayWorkerError,
    },
    stream_msg::AbciTimingInput,
};

struct RecordingDriver {
    relay_calls: usize,
}

impl ReplayDriver for RecordingDriver {
    type Bundle = u8;
    type Responses = ();

    fn relay(&mut self, _payload: &ReplayPayload) -> Result<(), ReplayEncodeError> {
        self.relay_calls += 1;
        Ok(())
    }

    fn decode_bundle(&mut self, _bytes: &[u8]) -> Option<Self::Bundle> {
        None
    }

    fn begin_block(&mut self) {
        panic!("begin_block must not run on invalid timestamp");
    }

    fn apply(&mut self, _block: &ConvertedBlock<Self::Bundle>) -> AppliedBlock<Self::Responses> {
        panic!("apply must not run on invalid timestamp");
    }

    fn send_execution_state(&mut self) {}

    fn fingerprint(&mut self, _responses: &Self::Responses) -> [u8; 32] {
        [0; 32]
    }

    fn publish_replica(
        &mut self,
        _block: &ConvertedBlock<Self::Bundle>,
        _height: u64,
        _fingerprint: Option<[u8; 32]>,
    ) {
    }

    fn archive(
        &mut self,
        _block: &ConvertedBlock<Self::Bundle>,
        _height: u64,
        _responses: ArchiveResponses<'_, Self::Responses>,
    ) {
    }

    fn finish_block(&mut self, _timing: AbciTimingInput) {}

    fn send_slow(&mut self, _block: ConvertedBlock<Self::Bundle>) -> bool {
        true
    }

    fn wait(&mut self, _duration: Duration) {}
}

#[test]
fn invalid_block_timestamp_is_rejected_before_relaying() {
    let mut worker = ReplayWorker::new(0, false);
    let mut rpc = GossipRpc::default();
    let mut driver = RecordingDriver { relay_calls: 0 };

    let client = Client {
        block: Block {
            signature: Signature {
                limbs: [0; 8],
                recovery: 0,
            },
            header: Header {
                address: [1; 20],
                hashes: vec![],
                // Invalid second_of_day (86_400) and invalid ordinal 0 in packed_date.
                timestamp: AdmittedTimestamp {
                    packed_date: 0,
                    second_of_day: 86_400,
                    nanoseconds: 0,
                },
                parent: Parent::QuorumCertificate(QuorumCertificate {
                    fields: [1, 1, 0, 0, 0],
                    hash: [0; 32],
                    votes: vec![],
                }),
            },
            commit_proof: None,
        },
        attachments: vec![Attachment {
            hash: [2; 32],
            bytes: vec![1, 2, 3],
        }],
    };

    let err = worker
        .receive(ReplayInput::Block(Box::new(client)), &mut rpc, &mut driver)
        .unwrap_err();
    assert!(
        matches!(
            err,
            ReplayWorkerError::Encode(ReplayEncodeError::InvalidTimestamp)
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        driver.relay_calls, 0,
        "invalid block must not be relayed before timestamp validation"
    );
    assert_eq!(worker.expected_parent(), 0);
    assert!(rpc.cached_rounds().is_none());
}
