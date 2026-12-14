//! Offline #115 batch cases from 0x4facd10, 0x4fadcc0 and 0x4fae100.
use node_runtime::{
    gossip_rpc::decode_client_blocks,
    peer_sync::{ClientBatchError, verify_client_batch},
};
use node115_certificate_caller::{Decision, block_digest};
use node115_nested_certificate_decision::{
    Context, StakeSetProvider,
    digest::digest,
    sigmap::{Address, Signature},
    signer::{SignaturePrimitives, VoteFrame},
    stake::{StakeMap, StakeSet},
};
use std::cell::RefCell;

const SIGNER: Address = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
];

struct Voters(StakeSet);

impl StakeSetProvider for Voters {
    fn stake_set(&self, _: &Context, round: u64) -> Option<&StakeSet> {
        assert_eq!(round, 22);
        Some(&self.0)
    }
}

struct Votes<'a> {
    trace: &'a RefCell<Vec<String>>,
    reject: bool,
}

impl SignaturePrimitives for Votes<'_> {
    fn digest(&self, variant: u64, frame: &VoteFrame) -> [u8; 32] {
        assert_eq!(variant, 1);
        assert_eq!(frame.signer, SIGNER);
        digest(frame)
    }

    fn recover(&self, signature: &Signature, _: &[u8; 32]) -> Option<Address> {
        assert_eq!(signature[0], 90);
        self.trace.borrow_mut().push("qc".into());
        (!self.reject).then_some(SIGNER)
    }
}

fn tag(result: Result<(), ClientBatchError<u8>>) -> u8 {
    use ClientBatchError::*;
    match result {
        Ok(()) => 46,
        Err(error) => match error {
            Empty => 21,
            ParentRound { .. } => 22,
            ParentHash { .. } => 23,
            InvalidAttachment(_) => 24,
            AttachmentHashes => 25,
            UnexpectedCommitProof => 26,
            MissingCommitProof => 27,
            SignedBlock(tag) | CommitProof(Decision::FrontRejected(tag)) => tag,
            CommitProof(decision) => decision.raw_tag().unwrap(),
        },
    }
}

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn retained_clients_match_native_links_hashes_and_error_order() {
    let cases =
        include_str!("../../../research/work-items/RE-012-node115-gossip-client-batch/cases.tsv");
    let context = Context {
        pair: [3, 11],
        quorum_fraction_bits: 0.5f64.to_bits(),
    };
    let voters = Voters(StakeSet {
        stakes: StakeMap::tree([(SIGNER, 123)]),
        validators: [SIGNER].into(),
        validator_count: 1,
    });
    let mut count = 0;
    for (i, line) in cases.lines().skip(1).enumerate() {
        let columns: Vec<_> = line.split('\t').collect();
        let start = columns[0].parse().unwrap();
        let fault = columns[1];
        let batch = decode_client_blocks(&bytes(columns[2]), 10_000_000)
            .unwrap()
            .unwrap();
        let trace = RefCell::new(Vec::new());
        let votes = Votes {
            trace: &trace,
            reject: fault == "vote",
        };
        let result = verify_client_batch(
            &batch,
            start,
            &context,
            &voters,
            &votes,
            |block, signature, ctx| {
                assert_eq!(ctx, &context);
                assert_eq!(block.address, SIGNER);
                let index = u64::from_le_bytes(signature[..8].try_into().unwrap());
                let limbs = [
                    index,
                    250,
                    251,
                    65535,
                    65536,
                    u64::from(u32::MAX),
                    1 << 32,
                    u64::MAX,
                ];
                for (raw, word) in signature.chunks_exact(8).zip(limbs) {
                    assert_eq!(raw, word.to_le_bytes());
                }
                assert_eq!(signature[64], 27 + (index % 2) as u8);
                let digest = block_digest(block)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                trace.borrow_mut().push(format!("{index}:{digest}"));
                if fault == format!("sig{index}") {
                    Err(1)
                } else if fault == format!("order{index}") {
                    Err(13)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(tag(result).to_string(), columns[3], "case {i}");
        assert_eq!(trace.into_inner().join(","), columns[4], "case {i}");
        count += 1;
    }
    assert_eq!(count, 601);
}
