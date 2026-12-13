//! 0x4d90ee0 and 0x4d915c0. The model and this test both substitute
//! deterministic identities at the recovery boundary.
use action_wire::{
    eip712::ChainSelector,
    keccak256,
    recover::{RecoverError, Secp256k1},
    user::{
        MultiSigAccount, MultiSigEnvelope, MultiSigError, MultiSigPayload, MultiSigState,
        NamedAction, UserSigningError,
    },
    ActionContext, Address,
};
use std::cell::RefCell;

const NAMED: &str =
    include_str!("../../../research/work-items/RE-005-node115-action-named-wire/named.tsv");
const CASES: &str =
    include_str!("../../../research/work-items/RE-005-node115-action-multisig/cases.tsv");
const USER: Address = [33; 20];

fn bytes(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|v| u8::from_str_radix(std::str::from_utf8(v).unwrap(), 16).unwrap())
        .collect()
}

fn address(i: u8) -> Address {
    keccak256(&[i; 64])[12..].try_into().unwrap()
}

fn named(index: usize, case: usize) -> Vec<u8> {
    let prefix = format!("{index}\t");
    let row = NAMED
        .lines()
        .find(|s| s.starts_with(&prefix) && s.split('\t').nth(2) == Some(&case.to_string()))
        .unwrap();
    bytes(row.split('\t').nth(4).unwrap())
}

fn signature(i: u8) -> [u8; 65] {
    let mut sig = [0; 65];
    sig[0] = i;
    sig[32..34].copy_from_slice(&[0x34, 0x12]);
    sig[64] = 27;
    sig
}

fn envelope<'a>(flags: u16, signatures: &'a [[u8; 65]], body: &'a [u8]) -> MultiSigEnvelope<'a> {
    MultiSigEnvelope {
        signature_chain_id_le: std::array::from_fn(|i| i as u8 + 1),
        signatures,
        payload: MultiSigPayload {
            payload_multi_sig_user: USER,
            outer_signer: address(if flags & 8 == 0 { 1 } else { 11 }),
        },
        msgpack_action: body,
    }
}

fn context(flags: u16) -> ActionContext {
    ActionContext {
        chain: if flags & 128 == 0 {
            ChainSelector::Mainnet
        } else {
            ChainSelector::Testnet
        },
        nonce: 0x0123456789abcdef + u64::from(flags & 256 != 0),
        vault_address: (flags & 32 != 0).then_some([3; 20]),
        expires_after: (flags & 64 != 0).then_some(123),
    }
}

struct State {
    flags: u16,
    threshold: u64,
    authorized: [Address; 10],
}

impl State {
    fn new(flags: u16, threshold: u64) -> Self {
        Self {
            flags,
            threshold,
            authorized: std::array::from_fn(|i| address(i as u8 + 1)),
        }
    }

    fn check_outer(&self, signer: Address) {
        assert_eq!(signer, address(if self.flags & 8 == 0 { 1 } else { 11 }));
    }
}

impl MultiSigState for State {
    fn account(&self, user: Address) -> Option<MultiSigAccount<'_>> {
        assert_eq!(user, USER);
        (self.flags & 1 == 0).then_some(MultiSigAccount {
            authorized: &self.authorized,
            threshold: self.threshold,
        })
    }
    fn is_l1_user(&self, signer: Address) -> bool {
        self.check_outer(signer);
        self.flags & 2 == 0
    }
    fn resolve_known_user(&self, signer: Address) -> Option<Address> {
        self.check_outer(signer);
        (self.flags & 4 == 0).then(|| address(if self.flags & 16 == 0 { 1 } else { 11 }))
    }
}

#[derive(Default)]
struct Curve(RefCell<Vec<(u8, [u8; 32])>>);

impl Secp256k1 for Curve {
    fn recover(&self, r: &[u8; 32], s: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        assert_eq!(&r[..31], &[0; 31]);
        assert_eq!(&s[..30], &[0; 30]);
        assert_eq!(&s[30..], &[0x12, 0x34]);
        assert_eq!(id, 0);
        self.0.borrow_mut().push((r[31], *digest));
        (r[31] != 0).then_some([r[31]; 64])
    }
}

#[test]
fn precheck_matches_both_caller_copies() {
    let mut n = 0;
    for line in CASES.lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let index = fields[0].parse().unwrap();
        let keys = bytes(fields[1]);
        let flags = fields[3].parse().unwrap();
        let state = State::new(flags, fields[2].parse().unwrap());
        let ctx = context(flags);
        let action = named(index, if index == 40 { 3 } else { 0 });
        let sigs: Vec<_> = keys.iter().copied().map(signature).collect();
        let wrapped = envelope(flags, &sigs, &action);
        let mut signer = wrapped.payload.outer_signer;
        if fields[4] != "-1" {
            signer[fields[4].parse::<usize>().unwrap()] ^= 1;
        }
        let wire = wrapped.encode().unwrap();
        let outer = NamedAction::parse(&wire).unwrap();
        let curve = Curve::default();
        let result = outer.check_multi_sig_payload(&ctx, &curve, signer, &state);
        let status = match result {
            Ok(user) => {
                assert_eq!(user, USER);
                0x1a2
            }
            Err(e) => e.tag().unwrap(),
        };
        assert_eq!(format!("{status:#x}"), fields[5], "{line}");
        let calls = curve.0.borrow();
        assert_eq!(calls.len(), fields[6].parse::<usize>().unwrap(), "{line}");
        for (i, (key, digest)) in calls.iter().enumerate() {
            assert_eq!(*key, keys[i]);
            assert_eq!(digest.as_slice(), bytes(fields[7]), "{line}");
        }
        n += 1;
    }
    assert_eq!(n, 203);
}

#[test]
fn outer_then_payload_and_late_failures() {
    let ctx = context(0);
    let state = State::new(0, 2);
    let action = named(40, 3);
    let sigs = [signature(2), signature(3)];
    let wrapper = envelope(0, &sigs, &action);
    let wire = wrapper.encode().unwrap();
    let outer = NamedAction::parse(&wire).unwrap();
    let curve = Curve::default();
    let inner = NamedAction::parse(&action).unwrap();
    assert_eq!(
        inner.verify_multi_sig(&ctx, &curve, &signature(1), &state),
        Err(MultiSigError::ExpectedMultiSig)
    );
    assert_eq!(
        outer.verify_multi_sig(&ctx, &curve, &signature(1), &state),
        Ok(USER)
    );
    let digest = inner.signing_digest(&ctx, Some(wrapper.payload)).unwrap();
    assert_eq!(
        *curve.0.borrow(),
        [
            (1, wrapper.signing_digest(&ctx).unwrap()),
            (2, digest),
            (3, digest)
        ]
    );
    curve.0.borrow_mut().clear();
    assert_eq!(
        outer.verify_multi_sig(&ctx, &curve, &signature(2), &state),
        Err(MultiSigError::InvalidOuterSigner)
    );
    let mut bad = signature(1);
    bad[64] = 34;
    assert_eq!(
        outer.verify_multi_sig(&ctx, &curve, &bad, &state),
        Err(MultiSigError::Signing(UserSigningError::Recovery(
            RecoverError::BadRecoveryByte
        )))
    );
    assert_eq!(curve.0.borrow().len(), 1);
    let sigs = [signature(2), signature(3), bad];
    let wire = envelope(0, &sigs, &action).encode().unwrap();
    let outer = NamedAction::parse(&wire).unwrap();
    assert_eq!(
        outer
            .verify_multi_sig(&ctx, &curve, &signature(1), &state)
            .unwrap_err()
            .tag(),
        Some(0x7e)
    );
}

#[test]
fn named_envelope_is_the_native_tagged_map() {
    let noop = named(0, 0);
    let mut sig = [0; 65];
    for (i, b) in sig.iter_mut().take(64).enumerate() {
        *b = i as u8;
    }
    sig[64] = 27;
    for count in [0, 3] {
        let sigs = vec![sig; count];
        let mut wrapper = envelope(0, &sigs, &noop);
        wrapper.payload = MultiSigPayload {
            payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
            outer_signer: std::array::from_fn(|i| i as u8 + 41),
        };
        let wire = wrapper.encode().unwrap();
        assert_eq!(wire, named(52, count));
        for i in 0..wire.len() {
            assert!(NamedAction::parse(&wire[..i]).is_none());
        }
    }
}
