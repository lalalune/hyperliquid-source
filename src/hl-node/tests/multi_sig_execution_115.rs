//! End-to-end #115 `multiSig` (tag `0xba`, arm 52) execution and Locus `ust`
//! (`+0x968`) membership tests.
//!
//! Grounds every check in #115:
//! - `0x5921e20` -> `0x4d90ee0`: pre-block `multi_sig_tracker`, `ust` (`0x12c`),
//!   known-user (`0x4d907c0` / `0x5b`), authorized outer (`0x12b`), signature
//!   count cap (`0x158`), authorized inner signers (`0x12d`), threshold (`0x125`),
//!   nested/unsupported inner (`0x121`), and skipping `0x124` (`0x5921ef6`).
//! - `0x3d38680`: `inner_weight * max(signatures.len(), 1)` `ust` charge.
//! - `0x5536770` -> `0x55f99b0`: inner action execution as `multiSigUser` (or
//!   resolved `vaultAddress` via `0x592227c` -> `0x36c2fa0`), plus inner
//!   `bypasses_restriction` (`0x5536bba` -> `0x36c30f0`).
//! - `RE-012-i11358-state-file-locus-ust` + `RE-010-i11358-locus-ust-writers`:
//!   loading decoded Locus `ust` rows and `spotSend` volume-writer row creation.

use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Cancel, OrderAction};
use action_wire::user::{
    ContainerMode, DataMode, L1Action, MultiSigEnvelope, MultiSigPayload, NamedAction,
    SignedAction, UserAction, UserSignedAction,
};
use action_wire::{ActionContext, Address};
use global_constants::ChainName;
use hl_node::block_actions::{encode_payload, ActionResult};
use hl_node::engine::{format_hex_20, NodeBlock, NodeEngine};
use hl_node::send_signed::sign_hash;
use hl_node::wallet::secret_key_to_address;
use node115_abci::state::state_ust::Ust;
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use hl_node::http_server::{http_post, HttpServerConfig, LocalHttpServer};
use hl_node::perp_ledger::PerpMarket;
use hl_node::trades::{TradeTerms, Trading};
use node115_base::bucket_guard::BucketGuard;
use std::sync::{Arc, RwLock};

const NOW: u64 = 1_735_689_600_000;
const SIG_CHAIN_ID_LE: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 0x66;
    b[1] = 0xee;
    b[2] = 0x06;
    b
};

struct Key {
    secret: [u8; 32],
    addr: Address,
}

impl Key {
    fn from_byte(seed: u8) -> Self {
        let mut secret = [0u8; 32];
        secret[31] = seed;
        secret[0] = seed.wrapping_mul(7).wrapping_add(1);
        let addr = secret_key_to_address(&secret).expect("valid synthetic secp256k1 key");
        Self { secret, addr }
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> [u8; 65] {
        sign_hash(&self.secret, digest).node_record()
    }
}

fn sign_direct<'a>(
    key: &Key,
    action: &'a [u8],
    nonce: u64,
    vault_address: Option<Address>,
) -> SignedAction<'a> {
    let parsed = NamedAction::parse(action).expect("valid named action");
    let ctx = ActionContext {
        chain: ChainSelector::Testnet,
        nonce,
        vault_address,
        expires_after: None,
    };
    let digest = parsed
        .signing_digest(&ctx, None)
        .expect("direct signing digest");
    SignedAction {
        signature: key.sign_digest(&digest),
        vault_address,
        action,
        is_frontend: false,
        nonce,
        expires_after: None,
    }
}

fn build_multi_sig(
    outer: &Key,
    multi_sig_user: Address,
    inner_signers: &[&Key],
    inner_wire: &[u8],
    nonce: u64,
    vault_address: Option<Address>,
) -> (Vec<u8>, [u8; 65]) {
    let payload = MultiSigPayload {
        payload_multi_sig_user: multi_sig_user,
        outer_signer: outer.addr,
    };
    let ctx = ActionContext {
        chain: ChainSelector::Testnet,
        nonce,
        vault_address,
        expires_after: None,
    };
    let inner_parsed = NamedAction::parse(inner_wire).expect("valid inner action");
    let inner_digest = inner_parsed
        .signing_digest(&ctx, Some(payload))
        .expect("inner multisig payload digest");
    let inner_sigs: Vec<[u8; 65]> = inner_signers
        .iter()
        .map(|k| k.sign_digest(&inner_digest))
        .collect();
    let outer_wire = MultiSigEnvelope {
        signature_chain_id_le: SIG_CHAIN_ID_LE,
        signatures: &inner_sigs,
        payload,
        msgpack_action: inner_wire,
    }
    .encode()
    .expect("encode multiSig envelope");
    let outer_parsed = NamedAction::parse(&outer_wire).expect("valid outer multiSig");
    let outer_digest = outer_parsed
        .signing_digest(&ctx, None)
        .expect("outer multiSig digest");
    let outer_sig = outer.sign_digest(&outer_digest);
    (outer_wire, outer_sig)
}

fn encode_convert_to_multi_sig(signers_json: &str, nonce: u64) -> Vec<u8> {
    UserSignedAction {
        signature_chain_id_le: SIG_CHAIN_ID_LE,
        chain: ChainSelector::Testnet,
        action: UserAction::ConvertToMultiSigUser {
            signers: signers_json,
            nonce,
        },
    }
    .encode(ContainerMode::Map, DataMode::Binary)
    .expect("encode convertToMultiSigUser")
}

fn ust_for(users: &[Address]) -> Ust {
    // Encode a canonical #115 MessagePack Locus `ust` array `[[user_bin20, {}], ...]`
    // and decode it through `Ust::decode` (`0x30afe30`).
    assert!(users.len() < 16);
    let mut mp = vec![0x90 | (users.len() as u8)];
    for u in users {
        mp.push(0x92);
        mp.push(0xc4);
        mp.push(20);
        mp.extend_from_slice(u);
        mp.push(0x80); // default UstRow
    }
    Ust::decode(&mp).expect("decode #115 Locus ust").0
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("hl-ms-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn multi_sig_convert_ust_membership_execute_weight_and_restart() {
    let dir = temp_dir("e2e");
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let ms_owner = Key::from_byte(11);
    let signer_a = Key::from_byte(12);
    let signer_b = Key::from_byte(13);
    let signer_c = Key::from_byte(14);
    let recipient = Key::from_byte(15);

    let mut engine = open();
    // Make accounts exist as L1 spot accounts (not yet in Locus `ust`).
    for addr in [ms_owner.addr, signer_a.addr, signer_b.addr, signer_c.addr] {
        engine.credit_spot_user_balance(addr, 0, 10_000_000_000).unwrap();
    }
    // Existing recipient account (no activation fee), but not yet in Locus `ust`.
    engine.credit_spot_user_balance(recipient.addr, 0, 0).unwrap();
    assert!(!engine.has_ust_row(&signer_a.addr));
    assert!(!engine.has_ust_row(&signer_b.addr));
    assert!(!engine.has_ust_row(&recipient.addr));

    // Block 1: ms_owner converts itself into a 2-of-3 multi-sig account.
    let mut authorized = [signer_a.addr, signer_b.addr, signer_c.addr];
    authorized.sort();
    let signers_json = format!(
        r#"{{"authorizedUsers":["{}","{}","{}"],"threshold":2}}"#,
        format_hex_20(&authorized[0]),
        format_hex_20(&authorized[1]),
        format_hex_20(&authorized[2]),
    );
    let convert_wire = encode_convert_to_multi_sig(&signers_json, NOW);
    let convert_signed = sign_direct(&ms_owner, &convert_wire, NOW, None);
    engine
        .apply_block(NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: encode_payload(NOW, &[convert_signed]).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Applied]);
    assert_eq!(
        engine.multi_sig_signers(&ms_owner.addr).unwrap().threshold,
        2
    );

    // Block 2: direct action from ms_owner now rejected with 0x124 (TAG_MULTI_SIG_KEY).
    let direct_name = L1Action::SetDisplayName {
        display_name: "direct-blocked",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let direct_signed = sign_direct(&ms_owner, &direct_name, NOW + 1, None);
    engine
        .apply_block(NodeBlock {
            height: 2,
            round: 2,
            proposer_id: 0,
            tx_payload: encode_payload(NOW + 1, &[direct_signed]).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(
        engine.last_action_results(),
        [ActionResult::Rejected(0x124)]
    );
    assert_eq!(engine.display_name(&ms_owner.addr), None);

    // Block 3: valid 2-of-3 multiSig fails with 0x12c because outer signer_a has no Locus `ust` row yet.
    let inner_name = L1Action::SetDisplayName {
        display_name: "ms-alice",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let (ms_wire_no_ust, ms_sig_no_ust) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &inner_name,
        NOW + 2,
        None,
    );
    engine
        .apply_block(NodeBlock {
            height: 3,
            round: 3,
            proposer_id: 0,
            tx_payload: encode_payload(
                NOW + 2,
                &[SignedAction {
                    signature: ms_sig_no_ust,
                    vault_address: None,
                    action: &ms_wire_no_ust,
                    is_frontend: false,
                    nonce: NOW + 2,
                    expires_after: None,
                }],
            )
            .unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(
        engine.last_action_results(),
        [ActionResult::Rejected(0x12c)]
    );

    // Load a decoded #115 Locus `ust` row for signer_a (and also prove spotSend creates `ust` rows).
    engine.load_locus_ust(&ust_for(&[signer_a.addr]));
    assert!(engine.has_ust_row(&signer_a.addr));

    // Also prove spotSend volume writer creates Locus `ust` rows for sender (signer_b) and recipient.
    let spot_send = UserSignedAction {
        signature_chain_id_le: SIG_CHAIN_ID_LE,
        chain: ChainSelector::Testnet,
        action: UserAction::SpotSend {
            destination: &format_hex_20(&recipient.addr),
            token: "USDC:0x00000000000000000000000000000000",
            amount: "1",
            time: NOW + 3,
        },
    }
    .encode(ContainerMode::Map, DataMode::Binary)
    .unwrap();
    engine.register_spot_token(SpotTokenSpec {
        name: "USDC".into(),
        sz_decimals: 8,
        wei_decimals: 8,
    });
    engine.set_spot_token_id(0, [0u8; 16]);
    engine.perps_mut().markets.push(PerpMarket {
        name: "ABC".into(),
        sz_decimals: 2,
        margin_table: 10,
        mark_px: 1_000_000,
        oracle_px: 1_000_000,
    });
    let spot_signed = sign_direct(&signer_b, &spot_send, NOW + 3, None);
    engine
        .apply_block(NodeBlock {
            height: 4,
            round: 4,
            proposer_id: 0,
            tx_payload: encode_payload(NOW + 3, &[spot_signed]).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Applied]);
    assert!(engine.has_ust_row(&signer_b.addr));
    assert!(engine.has_ust_row(&recipient.addr));

    // Block 5: 2-of-3 multiSig now succeeds: executes `setDisplayName` as `ms_owner`,
    // charges `inner_weight(1) * max(sigs=2, 1) = 2` to `ms_owner`, and consumes outer nonce.
    let before_weight = engine.charged_weight(&ms_owner.addr);
    let (ms_wire, ms_sig) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &inner_name,
        NOW + 4,
        None,
    );
    let signed_ms = SignedAction {
        signature: ms_sig,
        vault_address: None,
        action: &ms_wire,
        is_frontend: false,
        nonce: NOW + 4,
        expires_after: None,
    };
    engine
        .apply_block(NodeBlock {
            height: 5,
            round: 5,
            proposer_id: 0,
            tx_payload: encode_payload(NOW + 4, &[signed_ms]).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Applied]);
    assert_eq!(engine.display_name(&ms_owner.addr), Some("ms-alice"));
    assert_eq!(engine.display_name(&signer_a.addr), None);
    assert_eq!(engine.charged_weight(&ms_owner.addr) - before_weight, 2);

    // Block 6: replaying the exact same outer nonce fails with duplicate nonce (0xcd).
    engine
        .apply_block(NodeBlock {
            height: 6,
            round: 6,
            proposer_id: 0,
            tx_payload: encode_payload(NOW + 5, &[signed_ms]).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(
        engine.last_action_results(),
        [ActionResult::Rejected(0xcd)]
    );

    // Persist checkpoint, restart engine, and verify `multi_sig`, `ust`, and `display_name` survive.
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let mut restored = open();
    assert_eq!(restored.abci_state_root(), root);
    assert_eq!(restored.display_name(&ms_owner.addr), Some("ms-alice"));
    assert!(restored.has_ust_row(&signer_a.addr));
    assert!(restored.has_ust_row(&signer_b.addr));
    assert!(restored.has_ust_row(&recipient.addr));
    assert_eq!(restored.charged_weight(&ms_owner.addr), before_weight + 2);

    // Block 7: multiSig wrapping `convertToMultiSigUser` with `signers: null` converts back to single-sig.
    let revert_wire = encode_convert_to_multi_sig("null", NOW + 6);
    let (ms_revert_wire, ms_revert_sig) = build_multi_sig(
        &signer_b,
        ms_owner.addr,
        &[&signer_b, &signer_c],
        &revert_wire,
        NOW + 6,
        None,
    );
    restored
        .apply_block(NodeBlock {
            height: 7,
            round: 7,
            proposer_id: 0,
            tx_payload: encode_payload(
                NOW + 6,
                &[SignedAction {
                    signature: ms_revert_sig,
                    vault_address: None,
                    action: &ms_revert_wire,
                    is_frontend: false,
                    nonce: NOW + 6,
                    expires_after: None,
                }],
            )
            .unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(restored.last_action_results(), [ActionResult::Applied]);
    assert!(restored.multi_sig_signers(&ms_owner.addr).is_none());

    // Now direct action from ms_owner succeeds again!
    let direct_ok = L1Action::SetDisplayName {
        display_name: "single-again",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let direct_ok_signed = sign_direct(&ms_owner, &direct_ok, NOW + 7, None);
    restored
        .apply_block(NodeBlock {
            height: 8,
            round: 8,
            proposer_id: 0,
            tx_payload: encode_payload(NOW + 7, &[direct_ok_signed]).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(restored.last_action_results(), [ActionResult::Applied]);
    assert_eq!(restored.display_name(&ms_owner.addr), Some("single-again"));

    drop(restored);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_sig_error_tags_and_fail_closed_unsupported_inner() {
    let dir = temp_dir("errors");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let ms_owner = Key::from_byte(21);
    let signer_a = Key::from_byte(22);
    let signer_b = Key::from_byte(23);
    let outsider = Key::from_byte(24);
    let unknown_outer = Key::from_byte(25);

    for addr in [ms_owner.addr, signer_a.addr, signer_b.addr, outsider.addr] {
        engine.credit_spot_user_balance(addr, 0, 100).unwrap();
    }
    engine.load_locus_ust(&ust_for(&[
        signer_a.addr,
        signer_b.addr,
        outsider.addr,
        unknown_outer.addr,
    ]));

    // Convert ms_owner to 2-of-2 [signer_a, signer_b].
    let mut auth = [signer_a.addr, signer_b.addr];
    auth.sort();
    let signers_json = format!(
        r#"{{"authorizedUsers":["{}","{}"],"threshold":2}}"#,
        format_hex_20(&auth[0]),
        format_hex_20(&auth[1]),
    );
    let convert_wire = encode_convert_to_multi_sig(&signers_json, NOW);
    engine
        .apply_block(NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: encode_payload(NOW, &[sign_direct(&ms_owner, &convert_wire, NOW, None)])
                .unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Applied]);

    let inner = L1Action::EvmUserModify {
        using_big_blocks: Some(true),
    }
    .encode(ContainerMode::Map)
    .unwrap();

    // 1) 0x123: target is not a multi-sig user.
    let (w_123, s_123) = build_multi_sig(
        &signer_a,
        outsider.addr,
        &[&signer_a, &signer_b],
        &inner,
        NOW + 1,
        None,
    );
    // 2) 0x5b: outer signer has `ust` row but is not a known user account (L1Action ResolveKnownUser).
    let (w_5b, s_5b) = build_multi_sig(
        &unknown_outer,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &inner,
        NOW + 2,
        None,
    );
    // 3) 0x12b: outer signer is a known user with `ust` row, but not in authorizedUsers.
    let (w_12b, s_12b) = build_multi_sig(
        &outsider,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &inner,
        NOW + 3,
        None,
    );
    // 4) 0x158: more than 10 inner signatures.
    let eleven: Vec<&Key> = (0..11).map(|_| &signer_a).collect();
    let (w_158, s_158) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &eleven,
        &inner,
        NOW + 4,
        None,
    );
    // 5) 0x12d: inner signature from unauthorized outsider.
    let (w_12d, s_12d) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &outsider],
        &inner,
        NOW + 5,
        None,
    );
    // 6) 0x125: duplicate signer_a signatures -> unique count 1 < threshold 2.
    let (w_125, s_125) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &signer_a],
        &inner,
        NOW + 6,
        None,
    );
    // 7) 0x121: nested multiSig inside multiSig is unsupported.
    let (w_121, s_121) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &w_123,
        NOW + 7,
        None,
    );

    let batch = [
        SignedAction {
            signature: s_123,
            vault_address: None,
            action: &w_123,
            is_frontend: false,
            nonce: NOW + 1,
            expires_after: None,
        },
        SignedAction {
            signature: s_5b,
            vault_address: None,
            action: &w_5b,
            is_frontend: false,
            nonce: NOW + 2,
            expires_after: None,
        },
        SignedAction {
            signature: s_12b,
            vault_address: None,
            action: &w_12b,
            is_frontend: false,
            nonce: NOW + 3,
            expires_after: None,
        },
        SignedAction {
            signature: s_158,
            vault_address: None,
            action: &w_158,
            is_frontend: false,
            nonce: NOW + 4,
            expires_after: None,
        },
        SignedAction {
            signature: s_12d,
            vault_address: None,
            action: &w_12d,
            is_frontend: false,
            nonce: NOW + 5,
            expires_after: None,
        },
        SignedAction {
            signature: s_125,
            vault_address: None,
            action: &w_125,
            is_frontend: false,
            nonce: NOW + 6,
            expires_after: None,
        },
        SignedAction {
            signature: s_121,
            vault_address: None,
            action: &w_121,
            is_frontend: false,
            nonce: NOW + 7,
            expires_after: None,
        },
    ];
    engine
        .apply_block(NodeBlock {
            height: 2,
            round: 2,
            proposer_id: 0,
            tx_payload: encode_payload(NOW + 7, &batch).unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(
        engine.last_action_results(),
        [
            ActionResult::Rejected(0x123),
            ActionResult::Rejected(0x5b),
            ActionResult::Rejected(0x12b),
            ActionResult::Rejected(0x158),
            ActionResult::Rejected(0x12d),
            ActionResult::Rejected(0x125),
            ActionResult::Rejected(0x121),
        ]
    );
    assert!(!engine.user_has_big_blocks(&ms_owner.addr));

    // 8) Unsupported inner action (`gossipPriorityBid`):
    //    - when prechecks fail (1 sig < threshold 2), rejected with 0x125 (block NOT refused);
    //    - when prechecks pass (2 sigs), block is refused fail-closed!
    let unsupported_inner = L1Action::GossipPriorityBid {
        slot_id: 0,
        ip: "1.2.3.4",
        max_gas: None,
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let (w_unsup_fail, s_unsup_fail) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a],
        &unsupported_inner,
        NOW + 8,
        None,
    );
    engine
        .apply_block(NodeBlock {
            height: 3,
            round: 3,
            proposer_id: 0,
            tx_payload: encode_payload(
                NOW + 8,
                &[SignedAction {
                    signature: s_unsup_fail,
                    vault_address: None,
                    action: &w_unsup_fail,
                    is_frontend: false,
                    nonce: NOW + 8,
                    expires_after: None,
                }],
            )
            .unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(
        engine.last_action_results(),
        [ActionResult::Rejected(0x125)]
    );

    let (w_unsup_pass, s_unsup_pass) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &unsupported_inner,
        NOW + 9,
        None,
    );
    let err = engine
        .apply_block(NodeBlock {
            height: 4,
            round: 4,
            proposer_id: 0,
            tx_payload: encode_payload(
                NOW + 9,
                &[SignedAction {
                    signature: s_unsup_pass,
                    vault_address: None,
                    action: &w_unsup_pass,
                    is_frontend: false,
                    nonce: NOW + 9,
                    expires_after: None,
                }],
            )
            .unwrap(),
            evm_kvs_writes: vec![],
        })
        .expect_err("valid multiSig wrapping unimplemented inner action must fail closed");
    assert!(
        err.to_string().contains("gossipPriorityBid is not implemented"),
        "unexpected error: {err}"
    );

    drop(engine);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_sig_cancel_weight_restriction_bypass_and_vault_class() {
    let dir = temp_dir("weight_vault");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let ms_owner = Key::from_byte(31);
    let signer_a = Key::from_byte(32);
    let signer_b = Key::from_byte(33);

    for addr in [ms_owner.addr, signer_a.addr, signer_b.addr] {
        engine.credit_spot_user_balance(addr, 0, 100).unwrap();
    }
    engine.load_locus_ust(&ust_for(&[signer_a.addr]));

    let mut auth = [signer_a.addr, signer_b.addr];
    auth.sort();
    let signers_json = format!(
        r#"{{"authorizedUsers":["{}","{}"],"threshold":2}}"#,
        format_hex_20(&auth[0]),
        format_hex_20(&auth[1]),
    );
    let convert_wire = encode_convert_to_multi_sig(&signers_json, NOW);
    engine
        .apply_block(NodeBlock {
            height: 1,
            round: 1,
            proposer_id: 0,
            tx_payload: encode_payload(NOW, &[sign_direct(&ms_owner, &convert_wire, NOW, None)])
                .unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Applied]);

    // Insert 3 open orders for ms_owner so a 3-cancel action has inner_weight = 3.
    {
        let mut risk = UnboundedRiskOracle::default();
        for oid in 1..=3 {
            engine
                .books_mut()
                .insert_order(
                    0,
                    InsertOrderRequest {
                        oid,
                        user: ms_owner.addr,
                        side: Side::Bid,
                        limit_px: Px(100),
                        sz: Sz(5),
                        tif: Tif::Gtc,
                        reduce_only: false,
                        timestamp: 1,
                        cloid: None,
                        builder: None,
                    },
                    &mut risk,
                    &mut NoopOverflowSink,
                )
                .unwrap();
        }
    }
    assert_eq!(engine.open_orders_for_user(&ms_owner.addr).len(), 3);

    // Restrict ms_owner (`[exchange+0xb78]`).
    engine.restrict_user(ms_owner.addr);

    // 1) Restricted ms_owner CANNOT run `setDisplayName` via multiSig -> 0x41 (`0x5536bba`).
    let restricted_name = L1Action::SetDisplayName {
        display_name: "blocked",
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let (w_res, s_res) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &restricted_name,
        NOW + 1,
        None,
    );
    // 2) Restricted ms_owner CAN run `cancel` via multiSig because `0x36c30f0` bypasses
    //    restriction for `cancel`, and `0x3d38680` charges `3 * 2 = 6` weight!
    let cancel_wire = OrderAction::Cancel {
        cancels: vec![
            Cancel { asset: 0, oid: 1 },
            Cancel { asset: 0, oid: 2 },
            Cancel { asset: 0, oid: 3 },
        ],
        f: false,
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let (w_cancel, s_cancel) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &cancel_wire,
        NOW + 2,
        None,
    );
    // 3) `vaultAddress` on multiSig wrapping `setDisplayName` (class 2 in `0x36c2fa0`) -> 0x15.
    let some_vault = [0x99u8; 20];
    let (w_vault, s_vault) = build_multi_sig(
        &signer_a,
        ms_owner.addr,
        &[&signer_a, &signer_b],
        &restricted_name,
        NOW + 3,
        Some(some_vault),
    );

    let before_weight = engine.charged_weight(&ms_owner.addr);
    engine
        .apply_block(NodeBlock {
            height: 2,
            round: 2,
            proposer_id: 0,
            tx_payload: encode_payload(
                NOW + 3,
                &[
                    SignedAction {
                        signature: s_res,
                        vault_address: None,
                        action: &w_res,
                        is_frontend: false,
                        nonce: NOW + 1,
                        expires_after: None,
                    },
                    SignedAction {
                        signature: s_cancel,
                        vault_address: None,
                        action: &w_cancel,
                        is_frontend: false,
                        nonce: NOW + 2,
                        expires_after: None,
                    },
                    SignedAction {
                        signature: s_vault,
                        vault_address: Some(some_vault),
                        action: &w_vault,
                        is_frontend: false,
                        nonce: NOW + 3,
                        expires_after: None,
                    },
                ],
            )
            .unwrap(),
            evm_kvs_writes: vec![],
        })
        .unwrap();

    assert_eq!(
        engine.last_action_results(),
        [
            ActionResult::Rejected(0x120),
            ActionResult::Cancelled(vec![Ok(1), Ok(2), Ok(3)]),
            ActionResult::Rejected(0x15),
        ]
    );
    assert_eq!(engine.open_orders_for_user(&ms_owner.addr).len(), 0);
    // Weight is charged on admission before the restriction check:
    // restricted setDisplayName (1 * 2 = 2) + 3-cancel (3 * 2 = 6) = 8!
    assert_eq!(engine.charged_weight(&ms_owner.addr) - before_weight, 8);
    assert_eq!(engine.display_name(&ms_owner.addr), None);

    drop(engine);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `0x55f9ba8` in the router of inner actions calls the handler `0x58c2300` of
/// `reserveRequestWeight` for the multi-sig user. It pays, it gets the weight, and
/// its row is charged one for each signature
/// (`RE-010-i3924-reserve-request-weight-blocks`).
#[test]
fn multi_sig_user_pays_for_request_weight_and_gets_it() {
    let dir = temp_dir("reserve");
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    let ms_owner = Key::from_byte(41);
    let signer_a = Key::from_byte(42);
    let signer_b = Key::from_byte(43);
    for addr in [ms_owner.addr, signer_a.addr, signer_b.addr] {
        engine.credit_spot_user_balance(addr, 0, 100).unwrap();
    }
    engine.load_locus_ust(&ust_for(&[ms_owner.addr, signer_a.addr, signer_b.addr]));
    {
        let mut perps = engine.perps_mut();
        perps.markets.push(PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        let terms = TradeTerms {
            fee_rates: [0.0; 2],
            quote_price: 1.0,
            fee_shares: vec![],
            fee_remainder: [9; 20],
            max_withdraw_leverage: 10,
        };
        perps.trading = Some(Trading::new(terms, BucketGuard::new(0), BucketGuard::new(0)));
        perps.balances = [(ms_owner.addr, 7_000), (signer_a.addr, 7_000)].into();
    }
    let signers_json = format!(
        r#"{{"authorizedUsers":["{}","{}"],"threshold":2}}"#,
        format_hex_20(&signer_a.addr.min(signer_b.addr)),
        format_hex_20(&signer_a.addr.max(signer_b.addr)),
    );
    let convert_wire = encode_convert_to_multi_sig(&signers_json, NOW);
    let buy = |weight| {
        let action = L1Action::ReserveRequestWeight { weight, destination: None };
        action.encode(ContainerMode::Map).unwrap()
    };
    let both = [&signer_a, &signer_b];
    let (ten, five) = (buy(10), buy(5));
    let (first, first_sig) = build_multi_sig(&signer_a, ms_owner.addr, &both, &ten, NOW + 1, None);
    let (second, second_sig) = build_multi_sig(&signer_a, ms_owner.addr, &both, &five, NOW + 2, None);
    let signed = |action, signature, nonce| SignedAction {
        signature,
        vault_address: None,
        action,
        is_frontend: false,
        nonce,
        expires_after: None,
    };
    let blocks = [
        vec![sign_direct(&ms_owner, &convert_wire, NOW, None)],
        vec![signed(&first, first_sig, NOW + 1), signed(&second, second_sig, NOW + 2)],
    ];
    // 10 cost 5,000 and leave 2,000, which are not enough for 5.
    let expected = [vec![ActionResult::Applied], vec![ActionResult::Applied, ActionResult::Rejected(0x35)]];
    for ((height, block), expected) in (1..).zip(&blocks).zip(&expected) {
        engine
            .apply_block(NodeBlock {
                height,
                round: height,
                proposer_id: 0,
                tx_payload: encode_payload(NOW + height, block).unwrap(),
                evm_kvs_writes: vec![],
            })
            .unwrap();
        assert_eq!(engine.last_action_results(), expected);
    }
    let balances = &engine.perps().balances;
    let left = [ms_owner.addr, signer_a.addr, [9; 20]].map(|user| balances[&user]);
    assert_eq!(left, [2_000, 7_000, 5_000]);
    // One for the conversion, and two for each `multiSig`.
    assert_eq!(engine.charged_weight(&ms_owner.addr), 5);

    let config = HttpServerConfig { bind_addr: ([127, 0, 0, 1], 0).into(), serve_info: true, serve_evm_rpc: false };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let body = format!(r#"{{"type":"userRateLimit","user":"{}"}}"#, format_hex_20(&ms_owner.addr));
    let reply = http_post(server.local_addr(), "/info", &body).unwrap().body;
    assert_eq!(reply, r#"{"cumVlm":"0.0","nRequestsUsed":0,"nRequestsCap":10000,"nRequestsSurplus":5}"#);
    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
