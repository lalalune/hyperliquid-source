//! Wrapper modes, omitted type field on the outer route, and the inner digest.
use action_wire::{
    eip712::ChainSelector,
    recover::Secp256k1,
    user::{
        ContainerMode, DataMode, DecodedMultiSig, MultiSigEnvelope, NamedAction, SignedAction,
        SignedActionError,
    },
    ActionContext,
};
use std::cell::Cell;

const CASES: &str =
    include_str!("../../../research/work-items/RE-005-node115-multisig-wire/wrappers.tsv");

fn bytes(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

struct Capture(Cell<Option<[u8; 32]>>);

impl Secp256k1 for Capture {
    fn recover(&self, _: &[u8; 32], _: &[u8; 32], id: u8, digest: &[u8; 32]) -> Option<[u8; 64]> {
        assert_eq!(id, 0);
        assert_eq!(self.0.replace(Some(*digest)), None);
        Some([17; 64])
    }
}

#[test]
fn multisig_all_children_payload_and_outer_calls() {
    let mut seen = std::collections::BTreeSet::new();
    let mut converted = std::collections::BTreeSet::new();
    let mut total = 0;
    let mut modes = 0;
    for line in CASES.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let index: usize = row[0].parse().unwrap();
        let count: usize = row[1].parse().unwrap();
        let flags: u8 = row[2].parse().unwrap();
        assert!(seen.insert((index, count, flags)));
        let context = ActionContext {
            chain: ChainSelector::Mainnet,
            nonce: 0x0123456789abcdef,
            vault_address: (flags & 2 != 0).then_some([3; 20]),
            expires_after: (flags & 8 != 0).then_some(123),
        };
        let binary = bytes(row[4]);
        let outer: [u8; 32] = bytes(row[7]).try_into().unwrap();
        let inner: [u8; 32] = bytes(row[8]).try_into().unwrap();
        let decoded = DecodedMultiSig::decode(&binary).unwrap();
        assert_eq!(decoded.signatures.len(), count);
        let child = NamedAction::parse(decoded.action).unwrap();
        assert_eq!(child.variant().index, index);
        let inner_context = ActionContext {
            vault_address: None,
            expires_after: None,
            ..context
        };
        assert_eq!(
            child
                .signing_digest(&inner_context, Some(decoded.payload))
                .unwrap(),
            inner
        );
        let envelope = MultiSigEnvelope {
            signature_chain_id_le: decoded.signature_chain_id_le,
            signatures: &decoded.signatures,
            payload: decoded.payload,
            msgpack_action: decoded.action,
        };
        assert_eq!(envelope.encode().unwrap(), binary);
        assert_eq!(envelope.signing_digest(&context).unwrap(), outer);
        assert_eq!(
            NamedAction::parse(&binary)
                .unwrap()
                .signing_digest(&context, None)
                .unwrap(),
            outer
        );
        for flags in 0..4 {
            let mode = if flags & 1 == 0 {
                ContainerMode::Array
            } else {
                ContainerMode::Map
            };
            let data = if flags & 2 == 0 {
                DataMode::Binary
            } else {
                DataMode::Hex
            };
            let wire = bytes(row[3 + flags]);
            let value = DecodedMultiSig::decode(&wire)
                .unwrap_or_else(|| panic!("child={index} mode={flags}"));
            assert_eq!(
                value.signature_chain_id_le,
                std::array::from_fn(|i| i as u8 + 1)
            );
            assert_eq!(value.signatures, decoded.signatures);
            assert_eq!(
                value.payload.payload_multi_sig_user,
                std::array::from_fn(|i| i as u8 + 21)
            );
            assert_eq!(
                value.payload.outer_signer,
                std::array::from_fn(|i| i as u8 + 41)
            );
            assert_eq!(value.encode(mode).unwrap(), wire);
            assert!(wire.ends_with(value.action));
            let signed = SignedAction {
                action: &wire,
                signature: [0; 65],
                nonce: context.nonce,
                vault_address: context.vault_address,
                expires_after: context.expires_after,
                is_frontend: false,
            };
            let curve = Capture(Cell::new(None));
            let result = signed.recover_signer(context.chain, &curve, data, &mut [0; 5]);
            if index == 52 {
                assert_eq!(value.signing_body(data, &mut [0; 5]), None);
                assert_eq!(result, Err(SignedActionError::UnsupportedBody));
                assert_eq!(curve.0.get(), None);
            } else {
                converted.insert(index);
                assert_eq!(value.signing_body(data, &mut [0; 5]).unwrap(), binary);
                assert_eq!(result.unwrap(), action_wire::keccak256(&[17; 64])[12..]);
                assert_eq!(curve.0.get(), Some(outer));
                total += 1;
            }
            if matches!(index, 8 | 75) && data == DataMode::Hex {
                assert!(value.signing_body(data, &mut [0; 2]).is_none());
                assert!(value.signing_body(DataMode::Binary, &mut []).is_none());
                assert!(NamedAction::parse(&wire).is_none());
            }
            if mode == ContainerMode::Array || (data == DataMode::Hex && matches!(index, 8 | 75)) {
                assert!(NamedAction::parse(&wire).is_none());
            }
            assert!(DecodedMultiSig::decode(&wire[..wire.len() - 1]).is_none());
            let mut trailing = wire;
            trailing.push(0);
            assert!(DecodedMultiSig::decode(&trailing).is_none());
            modes += 1;
        }
    }
    assert_eq!(seen.len(), 115);
    assert_eq!(converted.len(), 91);
    assert_eq!(total, 456);
    assert_eq!(modes, 460);
}

#[test]
fn multisig_counts_modes_and_child_representation() {
    let case = CASES.lines().find(|l| l.starts_with("28\t")).unwrap();
    let row: Vec<_> = case.split('\t').collect();
    let compact = bytes(row[3]);
    let named = bytes(row[4]);
    let mut value = DecodedMultiSig::decode(&named).unwrap();
    let inner = DecodedMultiSig::decode(&compact).unwrap();
    assert_ne!(inner.action, value.action);
    // SpotUser has a map header in both modes, and an inner array only
    // in compact mode. A named digest cannot consume the compact form.
    value.action = inner.action;
    let mixed = value.encode(ContainerMode::Map).unwrap();
    assert!(NamedAction::parse(&mixed).is_none());
    for wire in [compact, named] {
        for i in 0..wire.len() {
            assert!(DecodedMultiSig::decode(&wire[..i]).is_none());
        }
        let mut wrong = wire;
        wrong[0] -= 1;
        assert!(DecodedMultiSig::decode(&wrong).is_none());
    }
    let row = CASES.lines().find(|l| l.starts_with("8\t0\t0\t")).unwrap();
    let raw = bytes(row.split('\t').nth(3).unwrap());
    let offset = raw.iter().position(|&m| m == 0x90).unwrap();
    for header in [&[0xdc, 0, 0][..], &[0xdd, 0xff, 0xff, 0xff, 0xff], &[0x91]] {
        let mut bad = raw.clone();
        bad.splice(offset..offset + 1, header.iter().copied());
        assert!(DecodedMultiSig::decode(&bad).is_none());
    }
}

#[test]
fn paired_agent_and_outer_connection_ids() {
    use action_wire::{
        rmp_signable::connection_id,
        user::{L1Action, MultiSigPayload},
    };
    let cases = include_str!("../../../research/work-items/RE-010-node115-rmp-signable/cases.tsv");
    let mut count = 0;
    for line in cases.lines().skip(1) {
        let row: Vec<_> = line.split('\t').collect();
        let number = |i: usize| row[i].parse::<u64>().unwrap();
        let value = number(1);
        let asset = u32::try_from(number(2)).unwrap();
        let action = match number(0) {
            0 => L1Action::Noop {},
            35 => L1Action::TwapCancel {
                asset,
                twap_id: value,
            },
            37 => L1Action::UpdateIsolatedMargin {
                asset,
                is_buy: number(3) == 1,
                ntli: value as i64,
            },
            ix => panic!("unexpected fixture arm {ix}"),
        };
        let body = action.encode(ContainerMode::Map).unwrap();
        let mut id = [0; 32];
        id[..8].copy_from_slice(&value.to_le_bytes());
        id[24..].copy_from_slice(&number(10).to_le_bytes());
        let signatures: Vec<_> = (0..number(9))
            .map(|i| {
                let mut sig = [0; 65];
                sig[..8].copy_from_slice(&i.to_le_bytes());
                sig[32..40].copy_from_slice(&(u64::MAX - i).to_le_bytes());
                sig[56..64].copy_from_slice(&i.to_le_bytes());
                sig[64] = u8::try_from(27 + i).unwrap();
                sig
            })
            .collect();
        let envelope = MultiSigEnvelope {
            signature_chain_id_le: id,
            signatures: &signatures,
            payload: MultiSigPayload {
                payload_multi_sig_user: std::array::from_fn(|i| 21 + i as u8),
                outer_signer: std::array::from_fn(|i| 41 + i as u8),
            },
            msgpack_action: &body,
        };
        // In the raw context the expiry tag occupies four bytes. The vault
        // tag occupies one. Each branch requires an exact value of one.
        let hash = |wire: &[u8]| {
            connection_id(
                wire,
                number(7),
                (number(8) == 1).then_some([0x83; 20]),
                (number(5) == 1).then(|| number(6)),
            )
        };
        assert_eq!(hash(&body).as_slice(), bytes(row[12]));
        assert_eq!(
            hash(&envelope.encode_signable().unwrap()).as_slice(),
            bytes(row[14])
        );
        count += 1;
    }
    assert_eq!(count, 102);
}
