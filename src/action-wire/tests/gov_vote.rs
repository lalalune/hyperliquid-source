//! #115 GovVote multisig only. No signing, hashing or recovery.
use action_wire::{
    eip712::{ChainSelector, VoteChoice},
    user::{MultiSigPayload, UserAction, UserSignedAction},
    ActionContext,
};

fn fixture() -> (UserSignedAction<'static>, MultiSigPayload, ActionContext) {
    // Bytes 0..112 of the native record should be a single ascending run.
    let nonce = 0x4746454443424140;
    let chain = ChainSelector::Mainnet;
    let vote = UserSignedAction {
        signature_chain_id_le: std::array::from_fn(|i| i as u8),
        chain,
        action: UserAction::GovVote {
            id: std::array::from_fn(|i| i as u8 + 32),
            choice: VoteChoice::Abstain,
            nonce,
        },
    };
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|i| i as u8 + 72),
        outer_signer: std::array::from_fn(|i| i as u8 + 92),
    };
    let context = ActionContext {
        chain,
        nonce,
        vault_address: None,
        expires_after: None,
    };
    (vote, payload, context)
}

#[test]
fn multisig_admission_and_error_writes() {
    let cases =
        include_str!("../../../research/work-items/RE-005-node115-action-signing/admission.tsv")
            .lines()
            .find_map(|line| line.strip_prefix("50\t1\t"))
            .unwrap();
    let (vote, payload, context) = fixture();
    assert_eq!(vote.action.variant().canonical_tag, 0xb8);
    assert_eq!(vote.action.schema(true).wrapper_va, 0x442fe20);
    assert_eq!(cases.split('\t').count(), 17);
    for (mask, code) in cases.split('\t').enumerate() {
        let mut ctx = context;
        if mask & 1 != 0 {
            ctx.chain = ChainSelector::Testnet;
        }
        if mask & 2 != 0 {
            ctx.vault_address = Some([0; 20]);
        }
        if mask & 4 != 0 {
            ctx.nonce ^= 1 << 63;
        }
        if mask & 8 != 0 {
            ctx.expires_after = Some(0);
        }
        let mut called = false;
        let result = vote
            .project_gov_vote_multisig(&ctx, payload, |_| {
                called = true;
                let mut reply = [0xff; 21];
                reply[0] = u8::from(mask == 16);
                reply[8..16].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
                reply
            })
            .unwrap();
        assert_eq!(called, mask == 0 || mask == 16);
        let tag = u16::from_str_radix(&code[2..], 16).unwrap();
        assert_eq!(result.tag(), tag, "mask {mask}");
        if mask != 0 {
            let mut expected = [0xcc; 23];
            expected[..2].copy_from_slice(&tag.to_le_bytes());
            if mask == 16 {
                expected[8..16].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            }
            let mut method = [0xcc; 23];
            let mut dispatch = [0xcc; 22];
            result.write_method(&mut method);
            result.write_dispatch(&mut dispatch);
            assert_eq!(method, expected);
            assert_eq!(dispatch, expected[..22]);
        }
    }
}

#[test]
fn exact_reply_test_and_signer_offsets() {
    let (vote, payload, ctx) = fixture();
    for tag in 0..=u8::MAX {
        let result = vote
            .project_gov_vote_multisig(&ctx, payload, |record| {
                assert!(record.iter().take(112).copied().eq(0..112));
                assert_eq!(record[112..], [3, 2]);
                let mut reply = std::array::from_fn(|i| i as u8);
                reply[0] = tag;
                reply
            })
            .unwrap();
        let mut method = [0xcc; 23];
        let mut dispatch = [0xcc; 22];
        result.write_method(&mut method);
        result.write_dispatch(&mut dispatch);
        if tag == 1 {
            assert_eq!(result.tag(), 0x7e);
            assert_eq!(method[8..16], [8, 9, 10, 11, 12, 13, 14, 15]);
            assert_eq!(dispatch, method[..22]);
        } else {
            assert_eq!(method[..3], [0xa2, 1, 1]);
            assert_eq!(dispatch[..2], [0xa2, 1]);
            assert!(method[3..].iter().copied().eq(1..=20));
            assert!(dispatch[2..].iter().copied().eq(1..=20));
        }
    }
}
