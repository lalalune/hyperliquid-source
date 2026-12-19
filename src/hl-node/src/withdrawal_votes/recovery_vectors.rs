//! Real secp256k1 recovery on both #115 bridge signature handlers.
//!
//! `0x44d7210` (withdrawal signatures) and `0x44d69f0` (validator-set
//! signatures) both build the request, derive the Agent payload through
//! `0x4526e40`, hash it with `0x46e1cb0` and recover through `0x1536a90`
//! (slot `0x64e0ad8`). Here [`recover`] does the same with the vendored
//! libsecp256k1, not an injected verifier. Every expected digest and address
//! comes from `RE-011-i3917-bridge-real-recovery/vectors.py`, which has its
//! own Keccak, ABI, EIP-712 and curve arithmetic. No private key: the
//! signatures are fixed public (r, s, v) values and the validators are the
//! addresses they recover to.

use super::recover;
use action_wire::recover::{recover_address, RecoverError};
use action_wire::rmp_signable::exchange_agent_digest;
use bridge::{
    canonical_bridge2_address, Bridge2State, BridgeAgentPayload, BridgeMachineError, BridgeVoteOutcome,
    ValidatorSetSnapshot, ValidatorSetUpdate, ValidatorStake,
};
use global_constants::ChainName;
use node115_consensus::verification_primitives;

const ROWS: &str = include_str!("../../../../research/work-items/RE-011-i3917-bridge-real-recovery/vectors.tsv");
const USER: [u8; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19];
const DEST: [u8; 20] = [20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39];
const USD: u64 = 900;
const NONCE: u64 = 7;
const OK: u16 = bridge::BRIDGE2_OK_DISCRIMINANT;

pub(crate) struct Row {
    pub(crate) case: String,
    pub(crate) kind: String,
    pub(crate) chain: ChainName,
    pub(crate) domain: String,
    pub(crate) signature: [u8; 65],
    pub(crate) digest: [u8; 32],
    pub(crate) result: Result<[u8; 20], u8>,
}

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N, "{text}");
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

pub(crate) fn rows() -> Vec<Row> {
    let rows: Vec<Row> = ROWS
        .lines()
        .skip(1)
        .map(|line| {
            let c: Vec<_> = line.split('\t').collect();
            let (r, s): ([u8; 32], [u8; 32]) = (hex(c[4]), hex(c[5]));
            let mut signature = [0; 65];
            // 0x1536a90 reads r and s little-endian.
            for i in 0..32 {
                (signature[i], signature[32 + i]) = (r[31 - i], s[31 - i]);
            }
            signature[64] = c[6].parse().unwrap();
            let result = match c[8].strip_prefix("error") {
                Some(kind) => Err(kind.parse().unwrap()),
                None => Ok(hex(c[8])),
            };
            Row {
                case: c[0].into(),
                kind: c[1].into(),
                chain: if c[2] == "3" { ChainName::Mainnet } else { ChainName::Testnet },
                domain: c[3].into(),
                signature,
                digest: hex(c[7]),
                result,
            }
        })
        .collect();
    assert_eq!(rows.len(), 124);
    rows
}

pub(crate) fn row<'a>(rows: &'a [Row], case: &str, kind: &str, chain: ChainName, domain: &str) -> &'a Row {
    let mut found = rows.iter().filter(|r| r.case == case && r.kind == kind && r.chain == chain && r.domain == domain);
    let row = found.next().unwrap();
    assert!(found.next().is_none());
    row
}

pub(crate) fn signer(rows: &[Row], case: &str, kind: &str, chain: ChainName) -> [u8; 20] {
    row(rows, case, kind, chain, "correct").result.unwrap()
}

pub(crate) fn bridge(chain: ChainName) -> Bridge2State {
    let mut state = Bridge2State::new(chain, canonical_bridge2_address(chain).unwrap());
    state.bal = 1_000;
    state
}

/// The set that `vectors.py` signs: (power, hot, cold) rows.
pub(crate) fn proposed() -> ValidatorSetUpdate {
    let members = [(100, 0xa1, 0xc1), (200, 0xa2, 0xc2), (300, 0xa3, 0xc3)];
    let members = members.map(|(p, h, c)| (p, [h; 20], [c; 20])).into();
    ValidatorSetUpdate { epoch: 64, members }
}

fn payload(kind: &str, chain: ChainName) -> BridgeAgentPayload {
    match kind {
        "withdrawal" => bridge(chain).request_withdrawal(USER, DEST, USD, NONCE).unwrap(),
        "valset" => proposed().request().to_agent_payload(chain, &canonical_bridge2_address(chain).unwrap()),
        _ => unreachable!(),
    }
}

/// Three validators of equal stake: a quorum needs all three (9 > 6, not 6 > 6).
fn electorate(hots: [[u8; 20]; 3]) -> ValidatorSetSnapshot {
    let stake = |(i, hot_address): (usize, [u8; 20])| ValidatorStake {
        key: [i as u8 + 1; 32],
        hot_address,
        cold_address: [0xee; 20],
        power: 100,
    };
    ValidatorSetSnapshot { epoch: 63, validators: hots.into_iter().enumerate().map(stake).collect() }
}

fn pending(votes: usize) -> Result<BridgeVoteOutcome, BridgeMachineError> {
    Ok(BridgeVoteOutcome::Pending { votes, ok_discriminant: OK })
}

fn quorum(votes: usize) -> Result<BridgeVoteOutcome, BridgeMachineError> {
    Ok(BridgeVoteOutcome::QuorumReached { votes, ok_discriminant: OK })
}

#[test]
fn digests_and_signers_equal_the_independent_vectors() {
    let curve = verification_primitives().curve;
    let rows = rows();
    for row in &rows {
        let p = payload(&row.kind, row.chain);
        let correct = exchange_agent_digest(p.source, p.connection_id, p.arb_chain_id);
        let other = if row.chain == ChainName::Mainnet { 421_614 } else { 42_161 };
        match row.domain.as_str() {
            "correct" => assert_eq!(correct, row.digest, "{}", row.case),
            "l1-1337" => assert_eq!(exchange_agent_digest(p.source, p.connection_id, 1337), row.digest),
            "other-arb" => assert_eq!(exchange_agent_digest(p.source, p.connection_id, other), row.digest),
            "sign-transaction" => assert_ne!(correct, row.digest),
            _ => unreachable!(),
        }
        let found = recover_address(&curve, &row.signature, &row.digest).map_err(RecoverError::kind);
        assert_eq!(found, row.result, "{} {} {:?} {}", row.case, row.kind, row.chain, row.domain);
        if row.domain == "correct" {
            assert_eq!(recover(&p, &row.signature), row.result.ok(), "{}", row.case);
        }
    }
    let errors = rows.iter().filter(|r| r.result.is_err()).count();
    assert_eq!((rows.len() - errors, errors), (80, 44));
}

/// Malformed and wrong-domain signatures change nothing; duplicates and the
/// high-s twin of a signature replace it without adding a vote.
#[test]
fn withdrawal_signatures_through_real_recovery() {
    let rows = rows();
    for chain in [ChainName::Testnet, ChainName::Mainnet] {
        let hots = ["v27", "v28", "r2"].map(|case| signer(&rows, case, "withdrawal", chain));
        let set = electorate(hots);
        let mut state = bridge(chain);
        state.request_withdrawal(USER, DEST, USD, NONCE).unwrap();
        let sig = |case: &str| row(&rows, case, "withdrawal", chain, "correct").signature;
        let sign = |state: &mut Bridge2State, hot, signature, set: &ValidatorSetSnapshot| {
            state.sign_withdrawal(hot, USER, DEST, USD, NONCE, signature, set, recover)
        };

        let before = state.clone();
        for row in rows.iter().filter(|r| r.kind == "withdrawal" && r.chain == chain && r.result.is_err()) {
            let outcome = sign(&mut state, hots[0], row.signature, &set);
            assert_eq!(outcome, Err(BridgeMachineError::RecoveryFailed), "{}", row.case);
        }
        for domain in ["l1-1337", "other-arb", "sign-transaction"] {
            let wrong = row(&rows, "v27", "withdrawal", chain, domain);
            let intended = wrong.result.unwrap();
            assert_ne!(intended, hots[0]);
            let set = electorate([intended, hots[1], hots[2]]);
            let outcome = sign(&mut state, intended, wrong.signature, &set);
            let error = BridgeMachineError::SignerMismatch { expected: intended, recovered: hots[0] };
            assert_eq!(outcome, Err(error));
        }
        let error = BridgeMachineError::SignerMismatch { expected: hots[0], recovered: hots[1] };
        assert_eq!(sign(&mut state, hots[0], sig("v28"), &set), Err(error.clone()));
        assert_eq!(error.discriminant(), Some(0x12e));
        assert_eq!(state, before);

        assert_eq!(sign(&mut state, hots[0], sig("v27"), &set), pending(1));
        let after_first = state.clone();
        assert_eq!(sign(&mut state, hots[0], sig("v0"), &set), pending(1));
        assert_eq!(sign(&mut state, hots[0], sig("v27"), &set), pending(1));
        assert_eq!(state, after_first);
        assert_eq!(sign(&mut state, hots[1], sig("v28"), &set), pending(2));
        // (r, n - s, v ^ 1) recovers the same key: it replaces the stored bytes.
        assert_eq!(sign(&mut state, hots[1], sig("high_s"), &set), pending(2));
        let key = state.pending_withdrawals.keys().next().unwrap().clone();
        assert_eq!(state.withdrawal_signatures[&key][&[2; 32]], sig("high_s"));
        assert!(!state.pending_withdrawals[&key].signed);
        assert_eq!(sign(&mut state, hots[2], sig("r2"), &set), quorum(3));
        assert!(state.pending_withdrawals[&key].signed);
        assert_eq!(sign(&mut state, hots[2], sig("r2"), &set), pending(3));
        assert_eq!(state.withdrawal_signatures[&key].len(), 3);
    }
}

#[test]
fn validator_set_signatures_through_real_recovery() {
    let rows = rows();
    let proposed = proposed();
    for chain in [ChainName::Testnet, ChainName::Mainnet] {
        let hots = ["v27", "v28", "r2"].map(|case| signer(&rows, case, "valset", chain));
        // The withdrawal and validator-set digests differ, so do the signers.
        assert_ne!(hots[0], signer(&rows, "v27", "withdrawal", chain));
        let set = electorate(hots);
        let mut state = bridge(chain);
        let sig = |case: &str| row(&rows, case, "valset", chain, "correct").signature;
        let sign = |state: &mut Bridge2State, hot, signature, set: &ValidatorSetSnapshot| {
            state.sign_validator_set_update(hot, &proposed, signature, set, Some(&proposed), recover)
        };

        let before = state.clone();
        for row in rows.iter().filter(|r| r.kind == "valset" && r.chain == chain && r.result.is_err()) {
            let outcome = sign(&mut state, hots[0], row.signature, &set);
            assert_eq!(outcome, Err(BridgeMachineError::RecoveryFailed), "{}", row.case);
        }
        for domain in ["l1-1337", "other-arb", "sign-transaction"] {
            let wrong = row(&rows, "v27", "valset", chain, domain);
            let intended = wrong.result.unwrap();
            let set = electorate([intended, hots[1], hots[2]]);
            let outcome = sign(&mut state, intended, wrong.signature, &set);
            let error = BridgeMachineError::SignerMismatch { expected: intended, recovered: hots[0] };
            assert_eq!(outcome, Err(error));
        }
        // A withdrawal signature is not a validator-set signature.
        let withdrawal = row(&rows, "v27", "withdrawal", chain, "correct");
        let other = withdrawal.result.unwrap();
        let outcome = sign(&mut state, other, withdrawal.signature, &electorate([other, hots[1], hots[2]]));
        let error = BridgeMachineError::SignerMismatch { expected: other, recovered: hots[0] };
        assert_eq!(outcome, Err(error));
        assert_eq!(state, before);

        assert_eq!(sign(&mut state, hots[0], sig("v27"), &set), pending(1));
        assert_eq!(sign(&mut state, hots[0], sig("v35"), &set), pending(1));
        assert_eq!(sign(&mut state, hots[1], sig("v28"), &set), pending(2));
        assert_eq!(sign(&mut state, hots[1], sig("high_s"), &set), pending(2));
        assert!(!state.validator_set_signatures[&64].decided);
        assert_eq!(sign(&mut state, hots[2], sig("r2"), &set), quorum(3));
        assert!(state.validator_set_signatures[&64].decided);
        assert_eq!(sign(&mut state, hots[2], sig("r2"), &set), pending(3));
        let round = &state.validator_set_signatures[&64];
        assert_eq!(round.signatures[&[1; 32]], sig("v35"));
        assert_eq!(round.signatures[&[2; 32]], sig("high_s"));
    }
}
