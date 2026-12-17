//! #115 offline recovery using the public secp256k1 0.29.0 compact vector.
//! Independent expected addresses in RE-005-node115-action-signing/recovery.py.
use hl_node::action_wire::{
    ActionContext,
    eip712::ChainSelector,
    recover::RecoverError,
    user::{
        ContainerMode, DataMode, MultiSigPayload, NamedAction, SignedAction, UserAction,
        UserSignedAction, UserSigningError,
    },
};
use hl_node::node115_consensus::verification_primitives;

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn recovery_uses_the_action_digest_and_native_scalar_order() {
    let curve = verification_primitives().curve;
    let mut sig = bytes::<65>(concat!(
        "98882e09f4ed6dc3659e43fc771e0cafa60b1f926f2b77041f744721adff7366",
        "898cb609d0ee128d06ae9aa3c48020ff9f705e02f80e1280a8ade05216971a4c1c"
    ));
    let context = ActionContext {
        chain: ChainSelector::Mainnet,
        nonce: 0x0123456789abcdef,
        vault_address: None,
        expires_after: None,
    };
    let action = UserSignedAction {
        signature_chain_id_le: std::array::from_fn(|i| i as u8 + 1),
        chain: context.chain,
        action: UserAction::CDeposit {
            wei: 65536,
            nonce: context.nonce,
        },
    };
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 21),
        outer_signer: std::array::from_fn(|i| i as u8 + 41),
    };
    let l1 = ActionContext {
        nonce: 42,
        vault_address: Some([0x22; 20]),
        expires_after: Some(999),
        ..context
    };
    let wire = action.encode(ContainerMode::Map, DataMode::Binary).unwrap();
    let named = NamedAction::parse(&wire).unwrap();
    let noop = NamedAction::parse(b"\x81\xa4type\xa4noop").unwrap();
    for v in [1, 28, 36, 254] {
        sig[64] = v;
        let records = [
            SignedAction {
                action: &wire,
                nonce: context.nonce,
                signature: sig,
                vault_address: None,
                expires_after: None,
                is_frontend: true,
            },
            SignedAction {
                action: b"\x81\xa4type\xa4noop",
                nonce: l1.nonce,
                signature: sig,
                vault_address: l1.vault_address,
                expires_after: l1.expires_after,
                is_frontend: false,
            },
        ];
        let encoded = SignedAction::encode_batch(&records, ContainerMode::Map).unwrap();
        let decoded = SignedAction::decode_batch(&encoded).unwrap();
        assert_eq!(decoded, records);
        assert_eq!(
            SignedAction::recover_named_batch(&decoded, context.chain, &curve),
            [
                Ok(bytes("9886cd182279b92e44c75441a41fa67215f8c119")),
                Ok(bytes("ed25536f3dabe6cd849f9b1810264fc3099d08b9")),
            ]
        );
        assert_eq!(
            named.recover_signer(&context, &curve, &sig, None),
            Ok(bytes("9886cd182279b92e44c75441a41fa67215f8c119"))
        );
        assert_eq!(
            named.recover_signer(&context, &curve, &sig, Some(payload)),
            Ok(bytes("b15e7c856ae33c8e9703663eb6e1bf91a947d05f"))
        );
        assert_eq!(
            noop.recover_signer(&l1, &curve, &sig, None),
            Ok(bytes("ed25536f3dabe6cd849f9b1810264fc3099d08b9"))
        );
        assert_eq!(
            action.recover_signer(&context, &curve, &sig, None),
            Ok(bytes("9886cd182279b92e44c75441a41fa67215f8c119"))
        );
        assert_eq!(
            action.recover_signer(&context, &curve, &sig, Some(payload)),
            Ok(bytes("b15e7c856ae33c8e9703663eb6e1bf91a947d05f"))
        );
        assert_eq!(
            l1.recover_l1_signer(&curve, b"\x81\xa4type\xa4noop", &sig),
            Ok(bytes("ed25536f3dabe6cd849f9b1810264fc3099d08b9"))
        );
    }
    sig[64] = 34;
    assert_eq!(
        action.recover_signer(&context, &curve, &sig, None),
        Err(UserSigningError::Recovery(RecoverError::BadRecoveryByte))
    );
    sig[64] = 35;
    sig[..32].fill(0xff);
    assert_eq!(
        action.recover_signer(&context, &curve, &sig, None),
        Err(UserSigningError::Recovery(RecoverError::CurveFailure))
    );
}

#[test]
fn public_recovery_vectors_cover_every_v_and_curve_failure_stage() {
    use hl_node::action_wire::recover::recover_address;
    let cases = include_str!(
        "../../../research/work-items/RE-010-node115-action-public-recovery/recovery.tsv"
    );
    let curve = verification_primitives().curve;
    let mut seen = [false; 256];
    let mut totals = [0; 3];
    for line in cases.lines().skip(1) {
        let mut row = line.split('\t');
        let signature = bytes::<65>(row.next().unwrap());
        let digest = bytes::<32>(row.next().unwrap());
        let expected = match row.next().unwrap() {
            "6" => {
                totals[2] += 1;
                Err(RecoverError::BadRecoveryByte)
            }
            "3" => {
                totals[1] += 1;
                Err(RecoverError::CurveFailure)
            }
            address => {
                totals[0] += 1;
                Ok(bytes::<20>(address))
            }
        };
        seen[signature[64] as usize] = true;
        assert_eq!(
            recover_address(&curve, &signature, &digest),
            expected,
            "{line}"
        );
    }
    assert!(seen.into_iter().all(|v| v));
    assert_eq!(totals, [241, 18, 31]);
}

#[test]
fn signer_entries_match_direct_inner_and_outer_recovery() {
    use hl_node::action_wire::user::{EnvelopeError, L1Action, MultiSigEnvelope};
    let cases =
        include_str!("../../../research/work-items/RE-010-node115-action-signer-entry/entries.tsv");
    let curve = verification_primitives().curve;
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|i| 21 + i as u8),
        outer_signer: std::array::from_fn(|i| 41 + i as u8),
    };
    let mut outcomes = [0; 3];
    for line in cases.lines().skip(1) {
        let row: [&str; 18] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let number = |i: usize| row[i].parse::<u64>().unwrap();
        let sig = bytes(row[0]);
        let value = number(2);
        let asset = u32::try_from(number(3)).unwrap();
        let action = match number(1) {
            0 => L1Action::Noop {},
            35 => L1Action::TwapCancel {
                asset,
                twap_id: value,
            },
            37 => L1Action::UpdateIsolatedMargin {
                asset,
                is_buy: number(4) == 1,
                ntli: value as i64,
            },
            _ => panic!("unknown action in trace"),
        };
        let context = ActionContext {
            chain: ChainSelector::from_byte(row[5].parse().unwrap()).unwrap(),
            nonce: number(8),
            vault_address: (number(9) == 1).then_some([0x83; 20]),
            expires_after: (number(6) == 1).then(|| number(7)),
        };
        let mut id = [0; 32];
        id[..8].copy_from_slice(&value.to_le_bytes());
        id[24..].copy_from_slice(&number(11).to_le_bytes());
        let signatures: Vec<_> = (0..number(10))
            .map(|i| {
                let mut item = [0; 65];
                item[..8].copy_from_slice(&i.to_le_bytes());
                item[32..40].copy_from_slice(&(!i).to_le_bytes());
                item[56..64].copy_from_slice(&i.to_le_bytes());
                item[64] = u8::try_from(27 + i).unwrap();
                item
            })
            .collect();
        let body = action.encode(ContainerMode::Map).unwrap();
        let outer = MultiSigEnvelope {
            signature_chain_id_le: id,
            signatures: &signatures,
            payload,
            msgpack_action: &body,
        };
        let wrapper = outer.encode().unwrap();
        let child = NamedAction::parse(&body).unwrap();
        let parent = NamedAction::parse(&wrapper).unwrap();
        let routes = [(child, None), (child, Some(payload)), (parent, None)];
        let digests = [
            action.signing_digest(&context, None).unwrap(),
            action.signing_digest(&context, Some(payload)).unwrap(),
            outer.signing_digest(&context).unwrap(),
        ];
        let recovered = [
            action.recover_signer(&context, &curve, &sig, None),
            action.recover_signer(&context, &curve, &sig, Some(payload)),
            outer.recover_signer(&context, &curve, &sig),
        ];
        for (i, (named, inner)) in routes.into_iter().enumerate() {
            let digest = bytes::<32>(row[12 + i]);
            assert_eq!(digests[i], digest);
            assert_eq!(named.signing_digest(&context, inner), Ok(digest));
            let expected = match row[15 + i] {
                "126/6" => {
                    outcomes[2] += 1;
                    Err(RecoverError::BadRecoveryByte)
                }
                "126/3" => {
                    outcomes[1] += 1;
                    Err(RecoverError::CurveFailure)
                }
                addr => {
                    outcomes[0] += 1;
                    Ok(bytes::<20>(addr))
                }
            };
            assert_eq!(recovered[i], expected.map_err(EnvelopeError::Recovery));
            assert_eq!(
                named.recover_signer(&context, &curve, &sig, inner),
                expected.map_err(UserSigningError::Recovery)
            );
        }
    }
    assert_eq!(outcomes, [153, 69, 72]);
}
