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
