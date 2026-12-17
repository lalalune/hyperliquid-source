//! Synthetic recovery boundary for the #115 timeout handler.
use node115_consensus::{
    nested_certificate::{
        sigmap::SigMap,
        signer::{SignaturePrimitives, VoteFrame},
        stake::{StakeMap, StakeSet},
    },
    *,
};
const CTX: Context = Context {
    pair: [7, 250],
    quorum_fraction_bits: 0.5f64.to_bits(),
};
const A: Address = [1; 20];
const B: Address = [2; 20];

struct Fixture(StakeSet);
impl Fixture {
    fn new() -> Self {
        Self(StakeSet {
            stakes: StakeMap::tree([(A, 3), (B, 1)]),
            validators: [A, B].into(),
            validator_count: 2,
        })
    }
}
impl StakeSetProvider for Fixture {
    fn stake_set(&self, _: &Context, round: u64) -> Option<&StakeSet> {
        (round == 250).then_some(&self.0)
    }
}
impl ProposerProvider for Fixture {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        Some(A)
    }
}
impl SignaturePrimitives for Fixture {
    fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
        unreachable!()
    }
    fn recover(&self, signature: &[u8; 65], _: &[u8; 32]) -> Option<Address> {
        Some(signature[..20].try_into().unwrap())
    }
}
impl AdmissionPrimitives for Fixture {
    fn digest_payload(&self, _: u64, _: &[u8]) -> [u8; 32] {
        [0; 32]
    }
}

fn input(signer: Address, round: u64) -> SignedTimeoutInput {
    let mut signature = [0; 65];
    signature[..20].copy_from_slice(&signer);
    SignedTimeoutInput {
        signer,
        signature,
        timeout_round: round,
        hardfork_pair: CTX.pair,
        high_qc: Certificate {
            sigs: SigMap::empty_ring(),
            pair: CTX.pair,
            f30: 250,
            f38: 250,
            f40: 250,
            hash: [0; 32],
        },
    }
}

#[test]
fn timeout_caps_by_local_round_only_after_qc_fails_to_advance() {
    let f = Fixture::new();
    for (current, remote, old, expected) in [
        (251, u64::MAX, 0, 251),
        (900, 400, 300, 400),
        (900, 400, 950, 950),
        (u64::MAX, u64::MAX, 0, u64::MAX),
    ] {
        let mut state = RoundState::new(A, current);
        let mut votes = HotStuffVoteState::default();
        if old != 0 {
            votes.signer_rounds.insert(A, old);
        }
        let msg = input(A, remote);
        let out = votes
            .record_signed_timeout(&mut state, msg.clone(), &CTX, &f, &f, &f)
            .unwrap()
            .unwrap();
        assert!(out.updated_highest_qc && !out.advance.advanced);
        assert_eq!(votes.signer_rounds[&A], expected);
        assert_eq!(state.timeouts, vec![msg.into()]);
    }
    let mut state = RoundState::new(A, 250);
    state.timeouts.push(input(B, 300).into());
    let mut votes = HotStuffVoteState::default();
    let out = votes
        .record_signed_timeout(&mut state, input(A, 400), &CTX, &f, &f, &f)
        .unwrap()
        .unwrap();
    assert!(out.advance.advanced);
    assert_eq!(state.round, 251);
    assert!(state.timeouts.is_empty() && votes.signer_rounds.is_empty());
}

#[test]
fn prefilter_precedes_admission_and_replacement_is_strict() {
    let f = Fixture::new();
    let mut state = RoundState::new(A, 500);
    let mut votes = HotStuffVoteState::default();
    let mut bad = input(A, 900);
    bad.signature[19] ^= 1;
    assert_eq!(
        votes.record_signed_timeout(&mut state, bad.clone(), &CTX, &f, &f, &f),
        Err(TimeoutAdmissionError::InvalidSigner)
    );
    assert!(
        votes.highest_qc.is_none() && votes.signer_rounds.is_empty() && state.timeouts.is_empty()
    );
    for key in [B, A] {
        votes
            .record_signed_timeout(&mut state, input(key, 400), &CTX, &f, &f, &f)
            .unwrap();
    }
    for round in [249, 250] {
        bad.high_qc.f30 = round;
        assert_eq!(
            votes.record_signed_timeout(&mut state, bad.clone(), &CTX, &f, &f, &f),
            Ok(None)
        );
    }
    assert_eq!(votes.signer_rounds[&A], 400);
    state.timeouts[0].high_qc_round = 249;
    state.timeouts[0].high_qc.f30 = 249;
    let msg = input(A, 501);
    votes
        .record_signed_timeout(&mut state, msg.clone(), &CTX, &f, &f, &f)
        .unwrap();
    assert_eq!(state.timeouts, vec![msg.into(), input(B, 400).into()]);
    assert_eq!(votes.signer_rounds[&A], 500);
    assert_eq!(votes.signer_rounds[&B], 400);
}
