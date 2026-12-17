//! RE-008-node115-consensus-signing. Public recovery vector and synthetic
//! logical fixtures only. No private keys, signature generation, or node I/O.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use node115_consensus::certificate_caller::{Block, Parent, Timestamp};
use node115_consensus::nested_certificate::{
    history::{Rounds, StakeHistory},
    primitives::NodePrimitives,
    recover::Secp256k1,
    sigmap::{SigMap, SigRow},
    signer::{SignaturePrimitives, VoteFrame},
    stake::{StakeMap, StakeSet},
};
use node115_consensus::stake_predicate::Row;
use node115_consensus::*;

const A: Address = [0x11; 20];
const B: Address = [0x22; 20];
const CTX: Context = Context {
    pair: [7, 250],
    quorum_fraction_bits: 0,
};

fn genesis() -> Certificate {
    Certificate {
        sigs: SigMap::empty_ring(),
        pair: CTX.pair,
        f30: 250,
        f38: 250,
        f40: 250,
        hash: [0; 32],
    }
}

fn block() -> Block {
    Block {
        address: A,
        hashes: vec![[0xab; 32]],
        timestamp: Timestamp {
            seconds: -2,
            nanos: 251,
        },
        parent: Parent::Simple(genesis()),
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn fixture(name: &str) -> (Vec<u8>, [u8; 32]) {
    let data =
        include_str!("../../../research/work-items/RE-008-node115-consensus-signing/fixtures.tsv");
    let line = data
        .lines()
        .find(|line| line.split_once('\t').unwrap().0 == name)
        .unwrap();
    let mut cols = line.split('\t').skip(1);
    (
        bytes(cols.next().unwrap()),
        bytes(cols.next().unwrap()).try_into().unwrap(),
    )
}

fn check(name: &str, message: SigningMessage<'_>) {
    let (wire, digest) = fixture(name);
    assert_eq!(message.encode_signing_bytes().unwrap(), wire, "{name}");
    assert_eq!(message.digest().unwrap(), digest, "{name}");
}

#[test]
fn packed_calendar_reaches_the_block_preimage() {
    // 1969-12-31 23:59:58. The four low bits never reach the writer.
    let mut input = block();
    for flags in 0..16 {
        let packed = (86_398_u64 << 32) | (1969 << 13) | (365 << 4) | flags;
        input.timestamp = Timestamp::from_packed_calendar(packed, 251);
        assert_eq!(input.timestamp, block().timestamp);
        check("block", SigningMessage::Block(&input));
    }
    input.timestamp = Timestamp::from_packed_calendar((1970 << 13) | (1 << 4), 251);
    assert_eq!(input.timestamp.seconds, 0);
    assert_ne!(
        SigningMessage::Block(&input).digest().unwrap(),
        fixture("block").1
    );
}

#[test]
fn five_dispatch_arms_and_all_snapshot_options() {
    check("block", SigningMessage::Block(&block()));
    let vote = VoteSigningPayload {
        voter: A,
        hardfork_version: 7,
        hardfork_round: 250,
        round: 65536,
        parent_round: 251,
        validator_set_round: 250,
        block_hash: [0xab; 32],
    };
    check("vote", SigningMessage::Vote(&vote));
    let frame = VoteFrame {
        signer: A,
        pair: CTX.pair,
        f30: 65536,
        f38: 251,
        f40: 250,
        hash: vote.block_hash,
    };
    assert_eq!(
        verification_primitives().digest(1, &frame),
        fixture("vote").1
    );
    let timeout = TimeoutSigningPayload {
        signer: A,
        hardfork_version: 7,
        hardfork_round: 250,
        timeout_round: 65536,
        high_qc_round: 250,
    };
    check("timeout", SigningMessage::Timeout(&timeout));
    assert_ne!(timeout.to_bytes(), fixture("timeout").0[1..]);
    check(
        "peer",
        SigningMessage::Peer(&PeerMsgSigningPayload {
            addr1: A,
            addr2: B,
            code: 65536,
            value: u64::MAX,
        }),
    );

    let mut status = StatusSigningPayload {
        sender: A,
        word_78: 251,
        word_a4: u32::MAX,
        signed_80: i64::MIN,
        word_88: 1 << 32,
        snapshot: None,
    };
    check("absent", SigningMessage::Status(&status));
    status.snapshot = Some(StatusSnapshot {
        map_and_set: None,
        addresses: None,
        values: SnapshotMap::Ring(VecDeque::new()),
    });
    check("empty", SigningMessage::Status(&status));
    let wrapped = || {
        let mut ring = VecDeque::from([(B, 1), (A, 251)]);
        ring.pop_front();
        ring.push_back((B, u64::MAX));
        assert!(!ring.as_slices().1.is_empty());
        SnapshotMap::Ring(ring)
    };
    for pair in [false, true] {
        for set in [false, true] {
            let name = format!("status{}{}", pair as u8, set as u8);
            let tree = SnapshotMap::Tree(BTreeMap::from([(B, u64::MAX), (A, 251)]));
            for values in [wrapped(), tree] {
                status.snapshot = Some(StatusSnapshot {
                    map_and_set: pair.then(|| {
                        (
                            SnapshotMap::Tree(BTreeMap::from([(B, 65536), (A, 250)])),
                            BTreeSet::from([B, A]),
                        )
                    }),
                    addresses: set.then(|| BTreeSet::from([B])),
                    values,
                });
                check(&name, SigningMessage::Status(&status));
            }
        }
    }
}

#[test]
fn published_secp256k1_recovery_vector_and_rejections() {
    // secp256k1 0.29.0 src/ecdsa/recovery.rs fixed compact vector for digest 1.
    let mut digest = [0; 32];
    digest[31] = 1;
    let mut sig = [0; 65];
    sig[..64].copy_from_slice(&bytes(concat!(
        "6673ffad2147741f04772b6f921f0ba6af0c1e77fc439e65c36dedf4092e8898",
        "4c1a971652e0ada880120ef8025e709fff2080c4a39aae068d12eed009b68c89"
    )));
    sig[..32].reverse();
    sig[32..64].reverse();
    let expected: Address = bytes("7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        .try_into()
        .unwrap();
    let primitives = verification_primitives();
    for v in [1, 28, 36, 254] {
        sig[64] = v;
        assert_eq!(primitives.recover(&sig, &digest), Some(expected));
    }
    for v in [0, 27, 35, 255] {
        sig[64] = v;
        assert_ne!(primitives.recover(&sig, &digest), Some(expected));
    }
    for v in [2, 26, 29, 34] {
        sig[64] = v;
        assert_eq!(primitives.recover(&sig, &digest), None);
    }
    sig[64] = 1;
    digest[0] ^= 1;
    assert_ne!(primitives.recover(&sig, &digest), Some(expected));
    sig[..32].fill(0xff);
    assert_eq!(primitives.recover(&sig, &digest), None);
    assert_eq!(primitives.recover(&[0; 65], &digest), None);
}

fn history(map: StakeMap) -> StakeHistory {
    let set = StakeSet {
        stakes: map,
        validators: BTreeSet::from([A, B]),
        validator_count: 2,
    };
    StakeHistory::new(Rounds::tree([(250, set)]), 250, 250, 0)
}

fn timeout(signer: Address) -> SignedTimeoutInput {
    SignedTimeoutInput {
        hardfork_pair: CTX.pair,
        timeout_round: 65536,
        signer,
        signature: [0; 65],
        high_qc: genesis(),
    }
}

struct Leader;
impl ProposerProvider for Leader {
    fn proposer_for_round(&self, _: u64) -> Option<Address> {
        Some(A)
    }
}
impl BlockProposerProvider for Leader {
    type Error = ();
    fn proposer_for_block(&self, _: u64, _: u64) -> Result<Address, ()> {
        Ok(A)
    }
}

// Resolve just two independently calculated digests. This isolates per-row
// encoding from elliptic curve recovery and forbids substituting the max for B.
struct KnownTimeouts;
impl SignaturePrimitives for KnownTimeouts {
    fn digest(&self, _: u64, _: &VoteFrame) -> [u8; 32] {
        unreachable!("genesis has no vote signatures")
    }
    fn recover(&self, _: &[u8; 65], digest: &[u8; 32]) -> Option<Address> {
        [("timeout", A), ("timeout_b", B)]
            .into_iter()
            .find_map(|(case, signer)| (fixture(case).1 == *digest).then_some(signer))
    }
}
impl AdmissionPrimitives for KnownTimeouts {
    fn digest_payload(&self, variant: u64, payload: &[u8]) -> [u8; 32] {
        verification_primitives().digest_payload(variant, payload)
    }
}

#[test]
fn quorum_uses_both_thresholds_and_rechecks_each_retained_round() {
    let ring = StakeMap::ring(
        vec![Row { key: B, weight: 1 }, Row { key: A, weight: 3 }],
        1,
        2,
    )
    .unwrap();
    for map in [ring, StakeMap::tree([(A, 3), (B, 1)])] {
        let provider = history(map);
        let ctx = Context {
            quorum_fraction_bits: 0.5f64.to_bits(),
            ..CTX
        };
        let stakes = TimeoutStakes {
            context: &ctx,
            provider: &provider,
        };
        assert_eq!(
            stakes.evaluate_timeout_quorum(250, &[A, A]),
            Ok((3, 4, false))
        );
        let mut state = RoundState::new(A, 65536);
        state.timeouts.push(timeout(A).into());
        let first = check_timeout_quorum_and_advance(&mut state, &stakes, &Leader).unwrap();
        assert!(first.amplified_local_timeout && !first.quorum_reached);
        assert_eq!(state.round, 65536);
        let mut other = timeout(B);
        other.high_qc.f30 = 249;
        state.timeouts.push(other.into());
        let second = check_timeout_quorum_and_advance(&mut state, &stakes, &Leader).unwrap();
        assert!(second.quorum_reached && second.should_try_propose);
        assert_eq!(state.round, 65537);
        assert!(state.timeouts.is_empty());
        let mut tc: VerifiableTimeoutCertificate = state.last_tc.unwrap().into();
        assert_eq!(tc.signatures[1].high_qc_round, 249);
        let err = verify_timeout_certificate(&tc, &ctx, &provider, &verification_primitives())
            .unwrap_err();
        assert_eq!(err.tag(), Some(9));
        verify_timeout_certificate(&tc, &ctx, &provider, &KnownTimeouts).unwrap();
        tc.signatures[1].high_qc_round = tc.high_qc.f30;
        assert_eq!(
            verify_timeout_certificate(&tc, &ctx, &provider, &KnownTimeouts),
            Err(TcVerifyError::InvalidTimeoutSignature(B))
        );
    }
}

#[test]
fn tc_selects_before_normalization_and_keeps_whole_last_duplicate() {
    for n in [20u8, 21, 64, 65, 66] {
        let mut entries: Vec<TimeoutEntry<Certificate>> =
            (1..n).rev().map(|k| timeout([k; 20]).into()).collect();
        let mut last = timeout([1; 20]);
        last.high_qc.f30 = 249;
        last.signature[64] = 28;
        entries.push(last.into());
        let built = select_highest_qc_timeout(65536, &entries).unwrap();
        assert_eq!(built.high_qc.f30, 250);
        assert_eq!(built.signers.len(), usize::from(n - 1));
        assert!(built.signers.windows(2).all(|r| r[0].signer < r[1].signer));
        assert_eq!(built.signers[0].high_qc_round, 249);
        assert_eq!(built.signers[0].signature[64], 28);
    }
}

// Observe the final curve input without generating any signatures. Each call
// still runs the real serializer, Keccak, scalar conversion and v mapping.
struct Observe(std::cell::RefCell<Vec<[u8; 32]>>);
impl Secp256k1 for Observe {
    fn recover(&self, _: &[u8; 32], _: &[u8; 32], _: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        self.0.borrow_mut().push(*digest);
        None
    }
}

#[test]
fn admission_digests_are_bound_to_the_same_inputs_as_the_rules() {
    let provider = history(StakeMap::tree([(A, 4)]));
    let observer = NodePrimitives {
        curve: Observe(Default::default()),
    };
    let observed = || observer.curve.0.borrow_mut().pop().unwrap();
    let invalid = |b: &Block| verify_signed_block(b, &[0; 65], &CTX, &provider, &observer, &Leader);
    let mut b = block();
    assert_eq!(invalid(&b), Err(BlockAdmissionError::InvalidSigner));
    assert_eq!(observed(), fixture("block").1);
    b.timestamp.nanos += 1;
    assert!(invalid(&b).is_err());
    assert_ne!(observed(), fixture("block").1);
    b.address = B;
    assert!(invalid(&b).is_err());
    assert!(observer.curve.0.borrow().is_empty());

    assert_eq!(
        admit_signed_timeout(timeout(A), &CTX, &provider, &observer),
        Err(TimeoutAdmissionError::InvalidSigner)
    );
    assert_eq!(observed(), fixture("timeout").1);
    let tc: VerifiableTimeoutCertificate = select_highest_qc_timeout(65536, &[timeout(A).into()])
        .unwrap()
        .into();
    assert_eq!(
        verify_timeout_certificate(&tc, &CTX, &provider, &observer)
            .unwrap_err()
            .tag(),
        Some(9)
    );
    assert_eq!(observed(), fixture("timeout").1);
    let qc = Certificate {
        sigs: SigMap::tree([SigRow {
            key: A,
            sig: [0; 65],
        }]),
        f30: 65536,
        f38: 251,
        hash: [0xab; 32],
        ..genesis()
    };
    assert_eq!(
        verify_certificate(&qc, &CTX, &provider, &observer),
        CertificateVerdict::Rejected(CertificateRejection::BadSignature)
    );
    assert_eq!(observed(), fixture("vote").1);
}

// Inject the public generator point at the curve boundary. This exercises
// admission and progression with deterministic identities without signing.
struct PublicPoint;
impl Secp256k1 for PublicPoint {
    fn recover(&self, _: &[u8; 32], _: &[u8; 32], _: u8, _: &[u8; 32]) -> Option<[u8; 64]> {
        Some(
            bytes(concat!(
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
            ))
            .try_into()
            .unwrap(),
        )
    }
}

#[test]
fn admitted_timeout_advances_and_supplies_a_verifiable_block_parent() {
    let signer: Address = bytes("7e5f4552091a69125d5dfcb7b8c2659029395bdf")
        .try_into()
        .unwrap();
    let primitives = NodePrimitives { curve: PublicPoint };
    let provider = StakeHistory::new(
        Rounds::tree([(
            250,
            StakeSet {
                stakes: StakeMap::tree([(signer, 100)]),
                validators: BTreeSet::from([signer]),
                validator_count: 1,
            },
        )]),
        250,
        250,
        0,
    );
    let schedule = ProposerScheduleHistory {
        jailed_snapshots: vec![(0, vec![])],
        stake_snapshots: vec![(0, vec![(signer, 100)])],
        ..Default::default()
    };
    let mut b = Block {
        address: signer,
        ..block()
    };
    let validate =
        |b: &Block| verify_signed_block(b, &[0; 65], &CTX, &provider, &primitives, &schedule);
    validate(&b).unwrap();
    let admitted = admit_signed_timeout(timeout(signer), &CTX, &provider, &primitives).unwrap();
    let mut state = RoundState::new(signer, admitted.timeout_round);
    state.timeouts.push(admitted.into());
    let stakes = TimeoutStakes {
        context: &CTX,
        provider: &provider,
    };
    let outcome = check_timeout_quorum_and_advance(&mut state, &stakes, &schedule).unwrap();
    assert!(outcome.quorum_reached && outcome.should_try_propose && state.leader_timer_enabled);
    let tc: VerifiableTimeoutCertificate = state.last_tc.unwrap().into();
    verify_timeout_certificate(&tc, &CTX, &provider, &primitives).unwrap();
    b.parent = Parent::Composite {
        primary: tc.high_qc,
        round: tc.round,
        timeout_rows: tc
            .signatures
            .into_iter()
            .map(|entry| certificate_caller::TimeoutRow {
                key: entry.signer,
                value: entry.high_qc_round,
                signature: entry.signature,
            })
            .collect(),
        optional: None,
    };
    validate(&b).unwrap();
    if let Parent::Composite { timeout_rows, .. } = &mut b.parent {
        timeout_rows[0].value -= 1;
    }
    let Err(BlockAdmissionError::BlockRulesRejected(error)) = validate(&b) else {
        panic!("corrupt TC passed")
    };
    assert_eq!(error.tag(), Some(0x0b));
    b.hashes.push(b.hashes[0]);
    let Err(BlockAdmissionError::BlockRulesRejected(error)) = validate(&b) else {
        panic!("duplicate hash passed")
    };
    assert_eq!(error.tag(), Some(0x2a));
}

#[test]
fn stake_lookup_uses_the_selected_certificate_before_hashing() {
    let provider = StakeHistory::new(Rounds::tree([]), 0, 0, 0);
    let observer = NodePrimitives {
        curve: Observe(Default::default()),
    };
    let mut t = timeout(A);
    t.high_qc.f40 = 249;
    assert_eq!(
        admit_signed_timeout(t, &CTX, &provider, &observer),
        Err(TimeoutAdmissionError::MissingStakeSet { round: 249 })
    );
    for (optional, round) in [
        (None, 250),
        (
            Some(Certificate {
                f40: 249,
                ..genesis()
            }),
            249,
        ),
    ] {
        let b = Block {
            parent: Parent::Composite {
                primary: genesis(),
                round: 65536,
                timeout_rows: vec![],
                optional,
            },
            ..block()
        };
        assert_eq!(
            verify_signed_block(&b, &[0; 65], &CTX, &provider, &observer, &Leader),
            Err(BlockAdmissionError::MissingStakeSet { round })
        );
    }
    assert!(observer.curve.0.borrow().is_empty());
}
