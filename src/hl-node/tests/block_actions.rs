//! Signed actions in blocks: what runs, what rejects one action, and what
//! refuses a block. There is no private key here. Any well-formed signature
//! recovers to some address, and the tests give the orders to that address.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{
    Cancel, CancelByCloid, Grouping, Order, OrderAction, OrderType, Quantity, TimeInForce,
};
use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{EngineError, NodeBlock, NodeEngine};
use hl_node::engine::format_hex_20;
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use node115_assets::pdi::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_consensus::verification_primitives;
use node115_orderbook::matching::{CancelError, InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};

/// 2025-01-01T00:00:00Z
const NOW: u64 = 1_735_689_600_000;
const DAY: u64 = 86_400_000;
const ASSET: u32 = 7;
const NOOP: &[u8] = b"\x81\xa4type\xa4noop";

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-actions-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
    fn open(&self) -> NodeEngine {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The public secp256k1 vector of `action_signing.rs`.
fn signature() -> [u8; 65] {
    let hex = concat!(
        "98882e09f4ed6dc3659e43fc771e0cafa60b1f926f2b77041f744721adff7366",
        "898cb609d0ee128d06ae9aa3c48020ff9f705e02f80e1280a8ade05216971a4c1c"
    );
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    SignedAction {
        signature: signature(),
        vault_address: None,
        action,
        is_frontend: false,
        nonce,
        expires_after: None,
    }
}

fn signer(record: &SignedAction<'_>) -> Address {
    record.recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve).unwrap()
}

fn cancel(oids: &[u64], f: bool) -> Vec<u8> {
    let cancels = oids.iter().map(|&oid| Cancel { asset: ASSET, oid }).collect();
    OrderAction::Cancel { cancels, f }.encode(ContainerMode::Map).unwrap()
}

fn place(engine: &mut NodeEngine, user: Address, oid: u64, cloid: Option<[u8; 16]>) {
    let request = InsertOrderRequest {
        oid,
        user,
        side: Side::Bid,
        limit_px: Px(100),
        sz: Sz(5),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: 1,
        cloid,
        builder: None,
    };
    let mut risk = UnboundedRiskOracle::default();
    engine.books_mut().insert_order(ASSET, request, &mut risk, &mut NoopOverflowSink).unwrap();
}

/// Only an account may sign these actions. An empty balance makes one.
fn open_accounts(engine: &mut NodeEngine, actions: &[SignedAction<'_>]) {
    for action in actions {
        engine.credit_spot_user_balance(signer(action), 0, 0).unwrap();
    }
}

fn apply(engine: &mut NodeEngine, tx_payload: Vec<u8>) -> Result<Vec<ActionResult>, EngineError> {
    let height = engine.latest_height() + 1;
    let block =
        NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block)?;
    Ok(engine.last_action_results().to_vec())
}

fn run(engine: &mut NodeEngine, time: u64, actions: &[SignedAction<'_>]) -> Vec<ActionResult> {
    apply(engine, encode_payload(time, actions).unwrap()).unwrap()
}

#[test]
fn a_block_cancels_only_orders_of_the_signer() {
    let dir = Dir::new("cancel");
    let mut engine = dir.open();
    let by_oid = cancel(&[1, 2, 3], false);
    let by_oid = signed(&by_oid, NOW);
    let by_cloid = OrderAction::CancelByCloid {
        cancels: vec![CancelByCloid { asset: ASSET, cloid: [4; 16] }],
        f: false,
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let by_cloid = signed(&by_cloid, NOW);
    place(&mut engine, signer(&by_oid), 1, None);
    place(&mut engine, [9; 20], 2, None);
    place(&mut engine, signer(&by_cloid), 4, Some([4; 16]));
    open_accounts(&mut engine, &[by_oid, by_cloid, signed(NOOP, NOW)]);
    let root = engine.abci_state_root();

    let results = run(&mut engine, NOW, &[by_oid, by_cloid, signed(NOOP, NOW)]);
    assert_eq!(
        results,
        [
            ActionResult::Cancelled(vec![
                Ok(1),
                Err(CancelError::WrongOwner),
                Err(CancelError::NotFound)
            ]),
            ActionResult::Cancelled(vec![Ok(4)]),
            ActionResult::Noop,
        ]
    );
    assert_ne!(engine.abci_state_root(), root);
    let left: Vec<_> = engine.books().get(&ASSET).unwrap().open_orders().iter().map(|o| o.oid).collect();
    assert_eq!(left, [2]);
    // A block without actions leaves no results behind.
    assert!(apply(&mut engine, b"opaque".to_vec()).unwrap().is_empty());
}

#[test]
fn an_altered_signature_does_not_reach_the_order() {
    let dir = Dir::new("signature");
    let mut engine = dir.open();
    let body = cancel(&[1], false);
    let good = signed(&body, NOW);
    place(&mut engine, signer(&good), 1, None);

    // Another recovery id gives another signer. An invalid one gives none, and
    // the actions after it still run.
    let (mut other, mut invalid) = (good, good);
    other.signature[64] ^= 7;
    invalid.signature[64] = 35;
    invalid.signature[..32].fill(0xff);
    let altered_nonce = SignedAction { nonce: NOW + 1, ..good };
    open_accounts(&mut engine, &[good, other, altered_nonce]);
    let results = run(&mut engine, NOW, &[invalid, other, altered_nonce, good]);
    let refused = ActionResult::Cancelled(vec![Err(CancelError::WrongOwner)]);
    assert_eq!(
        results,
        [
            ActionResult::Rejected(0x7e),
            refused.clone(),
            refused,
            ActionResult::Cancelled(vec![Ok(1)])
        ]
    );
}

#[test]
fn nonces_and_expiry_hold_across_a_restart() {
    let dir = Dir::new("nonce");
    let mut engine = dir.open();
    let noop = signed(NOOP, NOW);
    let expired = SignedAction { expires_after: Some(NOW - 1), ..noop };
    let last_moment = SignedAction { expires_after: Some(NOW), ..noop };
    let at = |nonce| signed(NOOP, nonce);
    let actions = [
        noop,
        expired,
        last_moment,
        at(NOW + DAY),
        at(NOW + DAY + 1),
        at(NOW - 2 * DAY),
        at(NOW - 2 * DAY - 1),
    ];
    open_accounts(&mut engine, &actions);
    let results = run(&mut engine, NOW, &actions);
    let (ok, rejected) = (ActionResult::Noop, ActionResult::Rejected);
    assert_eq!(
        results,
        [ok.clone(), rejected(0xd0), ok.clone(), ok.clone(), rejected(0xcc), ok, rejected(0xcb)]
    );
    engine.persist_checkpoint().unwrap();
    let root = engine.abci_state_root();
    drop(engine);

    let mut engine = dir.open();
    assert_eq!(engine.abci_state_root(), root);
    // An expired action has used its nonce. An earlier block time does not move
    // the clock back, or the last nonce would be admitted.
    let late = at(NOW - 2 * DAY - 1);
    assert_eq!(
        run(&mut engine, NOW - DAY, &[noop, expired, late]),
        [rejected(0xcd), rejected(0xcd), rejected(0xcb)]
    );
}

#[test]
fn a_cancel_of_too_many_rows_uses_its_nonce_and_changes_nothing() {
    let dir = Dir::new("rows");
    let mut engine = dir.open();
    let (full, over) = (cancel(&[1; 10_000], false), cancel(&[1; 10_001], false));
    let (full, over) = (signed(&full, NOW), signed(&over, NOW));
    place(&mut engine, signer(&over), 1, None);
    open_accounts(&mut engine, &[full, over]);
    let results = run(&mut engine, NOW, &[over, over, full]);
    assert_eq!(results[..2], [ActionResult::Rejected(0x158), ActionResult::Rejected(0xcd)]);
    assert!(matches!(&results[2], ActionResult::Cancelled(rows) if rows.len() == 10_000));
    assert_eq!(engine.books().get(&ASSET).unwrap().total_open_orders(), 1);
}

#[test]
fn blocks_that_cannot_be_executed_in_full_change_nothing() {
    let dir = Dir::new("refused");
    let mut engine = dir.open();
    let one = cancel(&[1], false);
    let one = signed(&one, NOW);
    // The vault address is signed too, so another key signs this one.
    let vault = SignedAction { vault_address: Some([3; 20]), ..one };
    place(&mut engine, signer(&one), 1, None);
    let trigger = cancel(&[8], false);
    let trigger = signed(&trigger, NOW);
    open_accounts(&mut engine, &[one, vault, trigger]);
    engine.trigger_book_mut().insert(TriggerOrder {
        oid: 8,
        // Only the acting account's own trigger order refuses the block.
        user: signer(&trigger),
        side: Side::Ask,
        limit_px: Px(1),
        sz: Sz(1),
        reduce_only: true,
        is_position_tpsl: false,
        trigger: TriggerCondition { is_market: true, trigger_px: Px(1), tpsl: Tpsl::Sl },
        timestamp: 1,
        cloid: None,
        peer_oid: None,
    });
    let root = engine.abci_state_root();

    let quantity = |n| Quantity::from_atoms(n).unwrap();
    let order = OrderAction::Order {
        orders: vec![Order {
            asset: ASSET,
            is_buy: true,
            price: quantity(100_000_000),
            size: quantity(100_000_000),
            reduce_only: false,
            order_type: OrderType::Limit(TimeInForce::Gtc),
            cloid: None,
        }],
        grouping: Grouping::Na,
        builder: None,
    }
    .encode(ContainerMode::Map)
    .unwrap();
    let fast = cancel(&[1], true);
    for (bad, reason) in [
        (signed(&order, NOW), "action 1: order is not implemented"),
        (signed(&fast, NOW), "action 1: cancel is not implemented"),
        (trigger, "action 1: cancelling a trigger order is not implemented"),
    ] {
        // The valid cancel before it must not take effect.
        let error = apply(&mut engine, encode_payload(NOW, &[one, bad]).unwrap()).unwrap_err();
        assert_eq!(error.to_string(), format!("block refused: {reason}"));
    }
    let valid = encode_payload(NOW, &[one]).unwrap();
    for end in 8..valid.len() {
        assert!(apply(&mut engine, valid[..end].to_vec()).is_err(), "prefix {end}");
    }
    assert!(apply(&mut engine, [&valid[..], &[0]].concat()).is_err());
    assert!(apply(&mut engine, encode_payload(u64::MAX, &[one]).unwrap()).is_err());
    assert_eq!((engine.latest_height(), engine.abci_state_root()), (0, root));

    // An account that is neither a vault nor a sub-account refuses only the action,
    // which leaves its nonce.
    let named = apply(&mut engine, encode_payload(NOW, &[vault]).unwrap()).unwrap();
    assert_eq!(named, [ActionResult::Rejected(7)]);
    assert_eq!(apply(&mut engine, valid).unwrap(), [ActionResult::Cancelled(vec![Ok(1)])]);
}

#[test]
fn a_multi_sig_action_is_rejected() {
    use action_wire::user::{MultiSigEnvelope, MultiSigPayload};
    let dir = Dir::new("multi-sig");
    let mut engine = dir.open();
    let payload = MultiSigPayload { payload_multi_sig_user: [2; 20], outer_signer: [3; 20] };
    let envelope =
        MultiSigEnvelope { signature_chain_id_le: [0; 32], signatures: &[], payload, msgpack_action: NOOP };
    let action = envelope.encode().unwrap();
    let one = signed(&action, NOW);
    assert_ne!(signer(&one), [3; 20]);
    open_accounts(&mut engine, &[one]);
    // The key is not the outer signer that the action names. The rejection
    // leaves the nonce, so the same action is rejected again in the same way.
    assert_eq!(run(&mut engine, NOW, &[one, one]), [const { ActionResult::Rejected(0x12b) }; 2]);
    // The noop after it runs.
    let noop = signed(NOOP, NOW);
    open_accounts(&mut engine, &[noop]);
    assert_eq!(run(&mut engine, NOW, &[one, noop]), [ActionResult::Rejected(0x12b), ActionResult::Noop]);
}

#[test]
fn link_staking_user_checks_presence_and_charges_the_nonce_even_on_rejection() {
    let dir = Dir::new("link-staking-user");
    let mut engine = dir.open();
    let peer = [0x61; 20];
    let encode = |nonce, is_finalize| {
        let action = UserAction::LinkStakingUser { user: peer, is_finalize, nonce };
        let mut signature_chain_id_le = [0; 32];
        signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
        let chain = ChainSelector::Testnet;
        UserSignedAction { signature_chain_id_le, chain, action }.encode(ContainerMode::Map, DataMode::Binary).unwrap()
    };
    let absent = encode(NOW, false);
    let first = signed(&absent, NOW);
    assert_eq!(run(&mut engine, NOW, &[first, first]), [ActionResult::Rejected(0x16f), ActionResult::Rejected(0xcd)]);
    engine.credit_staking_balance(peer, 0);
    let request = encode(NOW + 1, false);
    let next = signed(&request, NOW + 1);
    assert_ne!(signer(&next), peer);
    let finish = encode(NOW + 2, true);
    let wrong = signed(&finish, NOW + 2);
    let named = SignedAction { vault_address: Some(peer), ..next };
    assert_eq!(
        run(&mut engine, NOW + 2, &[named, next, wrong]),
        [ActionResult::Rejected(0x15), ActionResult::Applied, ActionResult::Rejected(0x16f)]
    );
    let pending = Some(hl_node::user_fees::StakingLink::Requested { staking_user: peer });
    assert_eq!(engine.staking_link(&signer(&next)), pending);
    assert_eq!(engine.staking_link(&peer), None);
    engine.persist_checkpoint().unwrap();
    let root = engine.abci_state_root();
    drop(engine);
    let mut engine = dir.open();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!(engine.staking_link(&signer(&next)), pending);
    assert_eq!(run(&mut engine, NOW + 3, &[next, first]), [ActionResult::Rejected(0xcd), ActionResult::Rejected(0xcd)]);
}

#[test]
fn disabling_an_unlinked_trader_refuses_one_action_and_spends_its_nonce() {
    let dir = Dir::new("disable-trader");
    let mut engine = dir.open();
    let action = UserAction::StakingLinkDisableTradingUser { trading_user: [0x62; 20], nonce: NOW };
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let chain = ChainSelector::Testnet;
    let body = UserSignedAction { signature_chain_id_le, chain, action }.encode(ContainerMode::Map, DataMode::Binary).unwrap();
    let request = signed(&body, NOW);
    let named = SignedAction { vault_address: Some([0x77; 20]), ..request };
    let noop = signed(NOOP, NOW);
    open_accounts(&mut engine, &[noop]);
    assert_eq!(
        run(&mut engine, NOW, &[named, request, request, noop]),
        [ActionResult::Rejected(0x15), ActionResult::Rejected(0x16f), ActionResult::Rejected(0xcd), ActionResult::Noop]
    );
}

fn convert(signers: &str, nonce: u64) -> Vec<u8> {
    let action = UserAction::ConvertToMultiSigUser { signers, nonce };
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let chain = ChainSelector::Testnet;
    UserSignedAction { signature_chain_id_le, chain, action }.encode(ContainerMode::Map, DataMode::Binary).unwrap()
}

#[test]
fn a_multi_sig_user_no_longer_signs_with_its_own_key() {
    let dir = Dir::new("convert-multi-sig");
    let mut engine = dir.open();
    let member = [0x44; 20];
    let text = |members: &[Address], threshold: u64| {
        let members: Vec<String> = members.iter().map(|m| format!("\"{}\"", format_hex_20(m))).collect();
        format!(r#"{{"authorizedUsers":[{}],"threshold":{threshold}}}"#, members.join(","))
    };
    let rows: Vec<Vec<u8>> = vec![
        convert("null", NOW),
        convert(&text(&[member, [0x45; 20]], 1), NOW + 1),
        convert(&text(&[member], 2), NOW + 2),
        convert(&text(&[member], 1), NOW + 3),
    ];
    let actions: Vec<_> = rows.iter().enumerate().map(|(i, row)| signed(row, NOW + i as u64)).collect();
    // One key signs all four, so each signature recovers to its own address. Give
    // each of them an account, and the member one.
    open_accounts(&mut engine, &actions);
    engine.credit_spot_user_balance(member, 0, 0).unwrap();
    let results = run(&mut engine, NOW, &actions);
    // Not a multi-sig user, an unknown member, a threshold above the members.
    assert_eq!(
        results,
        [
            ActionResult::Rejected(0x127),
            ActionResult::Rejected(0x128),
            ActionResult::Rejected(0x122),
            ActionResult::Applied,
        ]
    );
    // From the next block on, its own key cannot sign for it. The same action
    // again is rejected for that, and not for its nonce, which it leaves.
    assert_eq!(run(&mut engine, NOW + 1, &actions[3..]), [ActionResult::Rejected(0x124)]);
    // Another key still signs: its action is refused for the nonce that it used.
    assert_eq!(run(&mut engine, NOW + 1, &actions[..1]), [ActionResult::Rejected(0xcd)]);
}

/// `userToMultiSigSigners` reads `multi_sig_tracker` (RE-012-i11361-user-to-multi-sig-signers).
/// The expected reply is the row of `vectors.tsv` that the interpreted #115 writer gave.
#[test]
fn user_to_multi_sig_signers_reads_the_tracker_after_a_restart() {
    let vectors =
        include_str!("../../../research/work-items/RE-012-i11361-user-to-multi-sig-signers/vectors.tsv");
    let members = format!("{},{}", "43".repeat(20), "44".repeat(20));
    let expected = vectors
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{members}\t2\t")))
        .unwrap();
    let dir = Dir::new("multi-sig-info");
    let mut engine = dir.open();
    // The members out of order: the set and the reply are in address order.
    let (low, high) = ([0x43; 20], [0x44; 20]);
    let text = format!(
        r#"{{"authorizedUsers":["{}","{}"],"threshold":2}}"#,
        format_hex_20(&high),
        format_hex_20(&low)
    );
    let row = convert(&text, NOW);
    let action = signed(&row, NOW);
    open_accounts(&mut engine, &[action]);
    engine.credit_spot_user_balance(low, 0, 0).unwrap();
    engine.credit_spot_user_balance(high, 0, 0).unwrap();
    assert_eq!(run(&mut engine, NOW, &[action]), [ActionResult::Applied]);
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(dir.open())), config).unwrap();
    let ask = |user: &Address| {
        let body = format!(r#"{{"type":"userToMultiSigSigners","user":"{}"}}"#, format_hex_20(user));
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        (reply.status_code, reply.body)
    };
    assert_eq!(ask(&signer(&action)), (200, expected.to_owned()));
    // A member, or any account outside the tracker, is a miss.
    assert_eq!(ask(&low), (200, "null".to_owned()));
    assert_eq!(ask(&[9; 20]), (200, "null".to_owned()));
    server.stop();
}

/// `userRateLimit` reports the weight that each admitted action charged to its
/// signer, five times over when expired (RE-012-i11361-action-usage-charge).
#[test]
fn user_rate_limit_counts_the_weight_of_each_admitted_action_after_a_restart() {
    let dir = Dir::new("rate-limit");
    let mut engine = dir.open();
    let noop = signed(NOOP, NOW);
    let rows = cancel(&[1, 2, 3], false);
    let three = signed(&rows, NOW);
    let expired = SignedAction { expires_after: Some(NOW - 1), ..noop };
    place(&mut engine, signer(&three), 1, None);
    open_accounts(&mut engine, &[noop, three, expired]);
    let results = run(&mut engine, NOW, &[noop, three, expired]);
    assert_eq!(results[0], ActionResult::Noop);
    assert!(matches!(&results[1], ActionResult::Cancelled(rows) if rows.len() == 3));
    assert_eq!(results[2], ActionResult::Rejected(0xd0));
    // A refused nonce is not charged.
    assert_eq!(run(&mut engine, NOW, &[noop]), [ActionResult::Rejected(0xcd)]);
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(dir.open())), config).unwrap();
    let ask = |user: &Address| {
        let body = format!(r#"{{"type":"userRateLimit","user":"{}"}}"#, format_hex_20(user));
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        (reply.status_code, reply.body)
    };
    for (user, used) in [(signer(&noop), 1), (signer(&three), 3), (signer(&expired), 5), ([9; 20], 0)] {
        let expected = format!(
            r#"{{"cumVlm":"0.0","nRequestsUsed":{used},"nRequestsCap":10000,"nRequestsSurplus":0}}"#
        );
        assert_eq!(ask(&user), (200, expected));
    }
    server.stop();
}

/// Every reply of the interpreted #115 writer `0x2f19210`, byte for byte.
#[test]
fn the_multi_sig_signers_writer_matches_node_115() {
    use info_api::response::extended::{MultiSigSignersSnapshot, multisig_signers_json};
    let vectors =
        include_str!("../../../research/work-items/RE-012-i11361-user-to-multi-sig-signers/vectors.tsv");
    let mut cases = 0;
    for line in vectors.lines().skip(1) {
        let [members, threshold, expected] = line.split('\t').collect::<Vec<_>>()[..] else { panic!("{line}") };
        let authorized_users = members
            .split(',')
            .filter(|m| *m != "-")
            .map(|m| std::array::from_fn(|i| u8::from_str_radix(&m[2 * i..2 * i + 2], 16).unwrap()))
            .collect();
        let snapshot = MultiSigSignersSnapshot { authorized_users, threshold: threshold.parse().unwrap() };
        assert_eq!(multisig_signers_json(Some(&snapshot)), expected);
        cases += 1;
    }
    assert_eq!(cases, 14);
    assert_eq!(multisig_signers_json(None), "null");
}

/// Every interpreted #115 `subAccounts` reply (arm 19, row writer `0x2f135d0`) is the
/// composition of the clearinghouseState (arm 8) and spotClearinghouseState (arm 9)
/// replies that #115 gives for the same nested values.
#[test]
fn the_sub_accounts_row_writer_matches_node_115() {
    let replies = include_str!("../../../research/work-items/RE-012-i11361-sub-accounts/vectors.tsv");
    let rows = include_str!("../../../research/work-items/RE-012-i11361-sub-accounts/rows.tsv");
    let hex = |text: &str| -> Vec<u8> {
        (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
    };
    let address = |text: &str| -> Address { hex(text.strip_prefix("0x").unwrap()).try_into().unwrap() };
    let mut checked = 0;
    for line in replies.lines().skip(1) {
        let [case, count, expected] = line.split('\t').collect::<Vec<_>>()[..] else { panic!("{line}") };
        let parts: Vec<_> = rows
            .lines()
            .skip(1)
            .map(|row| row.split('\t').collect::<Vec<_>>())
            .filter(|row| row[0] == case)
            .map(|row| {
                let name = String::from_utf8(if row[2] == "-" { Vec::new() } else { hex(row[2]) }).unwrap();
                hl_node::sub_accounts::info_row_json(&name, &address(row[3]), &address(row[4]), row[5], row[6])
            })
            .collect();
        let composed = if count == "-" { "null".to_owned() } else { format!("[{}]", parts.join(",")) };
        assert_eq!(composed, expected, "{case}");
        checked += 1;
    }
    assert_eq!(checked, 6);
}

/// Every interpreted #115 `subAccounts2` reply (arm 20, row writer `0x2f13750`) is
/// rebuilt from the clearinghouseState (arm 8) and spotClearinghouseState (arm 9)
/// replies that #115 gives for the same nested values, the DEX names and the
/// abstraction byte.
#[test]
fn the_sub_accounts2_row_writer_matches_node_115() {
    let replies = include_str!("../../../research/work-items/RE-012-i11361-sub-accounts2/vectors.tsv");
    let rows = include_str!("../../../research/work-items/RE-012-i11361-sub-accounts2/rows.tsv");
    let hex = |text: &str| -> Vec<u8> {
        if text == "-" {
            return Vec::new();
        }
        (0..text.len() / 2).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect()
    };
    let text = |cell: &str| String::from_utf8(hex(cell)).unwrap();
    let address = |text: &str| -> Address { hex(text.strip_prefix("0x").unwrap()).try_into().unwrap() };
    let (mut checked, mut pairs) = (0, 0);
    for line in replies.lines().skip(1) {
        let [case, count, expected] = line.split('\t').collect::<Vec<_>>()[..] else { panic!("{line}") };
        let parts: Vec<_> = rows
            .lines()
            .skip(1)
            .map(|row| row.split('\t').collect::<Vec<_>>())
            .filter(|row| row[0] == case)
            .map(|row| {
                let names: Vec<_> = row[7..].chunks(2).map(|pair| text(pair[0])).collect();
                let dexes: Vec<_> = names.iter().zip(row[7..].chunks(2)).map(|(name, pair)| (name.as_str(), pair[1])).collect();
                pairs += dexes.len();
                let abstraction = row[5].parse().unwrap();
                hl_node::sub_accounts::info2_row_json(&text(row[2]), &address(row[3]), &address(row[4]), &dexes, row[6], abstraction)
            })
            .collect();
        let composed = if count == "-" { "null".to_owned() } else { format!("[{}]", parts.join(",")) };
        assert_eq!(composed, expected, "{case}");
        checked += 1;
    }
    assert_eq!((checked, pairs), (6, 8));
}

#[test]
fn sub_accounts2_has_no_dex_to_refuse() {
    let dir = Dir::new("sub-accounts2-info");
    let mut engine = dir.open();
    list_market(&mut engine);
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let body = format!(r#"{{"type":"subAccounts2","user":"{}"}}"#, format_hex_20(&[9; 20]));
    let reply = http_post(server.local_addr(), "/info", &body).unwrap();
    // An account without rows is null (500 before this reply was served).
    assert_eq!((reply.status_code, reply.body), (200, "null".to_owned()));
    server.stop();
}

#[test]
fn sub_accounts_select_the_dex_before_the_rows() {
    let dir = Dir::new("sub-accounts-info");
    let mut engine = dir.open();
    list_market(&mut engine);
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let ask = |extra: &str| {
        let body = format!(r#"{{"type":"subAccounts","user":"{}"{extra}}}"#, format_hex_20(&[9; 20]));
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        (reply.status_code, reply.body)
    };
    // An account without rows is null on the first DEX, and an error on an unknown one.
    assert_eq!(ask(""), (200, "null".to_owned()));
    assert_eq!(ask(r#","dex":"""#), (200, "null".to_owned()));
    assert_eq!(ask(r#","dex":"xyz""#).0, 500);
    server.stop();
}

#[test]
fn exchange_status_has_the_clock_of_the_blocks() {
    let dir = Dir::new("status");
    let status = || {
        let config = HttpServerConfig {
            bind_addr: ([127, 0, 0, 1], 0).into(),
            serve_info: true,
            serve_evm_rpc: false,
        };
        // A restored engine each time, so the clock is also in the checkpoint.
        let server = LocalHttpServer::start(Arc::new(RwLock::new(dir.open())), config).unwrap();
        let reply = http_post(server.local_addr(), "/info", r#"{"type":"exchangeStatus"}"#).unwrap();
        server.stop();
        assert_eq!(reply.status_code, 200);
        reply.body
    };
    let at = |time: u64| format!(r#"{{"specialStatuses":null,"time":{time}}}"#);
    let block = |payload: Vec<u8>| {
        let mut engine = dir.open();
        let result = apply(&mut engine, payload);
        engine.persist_checkpoint().unwrap();
        result.is_ok()
    };
    let timed = |time| encode_payload(time, &[signed(NOOP, time)]).unwrap();
    assert_eq!(status(), at(0));
    assert!(block(timed(NOW + 123)));
    assert_eq!(status(), at(NOW + 123));
    // Neither an earlier block, nor one without a time, nor a refused one moves it.
    assert!(block(timed(NOW)));
    assert!(block(b"opaque".to_vec()));
    assert!(!block(timed(NOW + DAY)[..20].to_vec()));
    assert_eq!(status(), at(NOW + 123));
    assert!(block(timed(NOW + DAY)));
    assert_eq!(status(), at(NOW + DAY));
}

const BUILDER: Address = [0xb1; 20];

fn approval(chain: ChainSelector, max_fee_rate: &str, nonce: u64) -> Vec<u8> {
    let action = UserAction::ApproveBuilderFee { max_fee_rate, builder: BUILDER, nonce };
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    UserSignedAction { signature_chain_id_le, chain, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap()
}

fn list_market(engine: &mut NodeEngine) {
    engine.perps_mut().markets.push(PerpMarket {
        name: "ABC".into(),
        sz_decimals: 2,
        margin_table: 50,
        oracle_px: 10_000,
        mark_px: 10_000,
    });
}

fn builder_balance(engine: &mut NodeEngine, balance: i64) {
    engine.perps_mut().balances.insert(BUILDER, balance);
}

/// Run one approval in a block. Returns its signer too.
fn approve(engine: &mut NodeEngine, fee: &str, nonce: u64) -> (Address, ActionResult) {
    let body = approval(ChainSelector::Testnet, fee, nonce);
    let record = signed(&body, nonce);
    let result = run(engine, NOW, &[record]).remove(0);
    (signer(&record), result)
}

#[test]
fn a_signed_approval_sets_the_fee_that_info_reports() {
    let dir = Dir::new("approve");
    let mut engine = dir.open();
    list_market(&mut engine);
    builder_balance(&mut engine, 100_000_000);
    let root = engine.abci_state_root();
    let (user, result) = approve(&mut engine, "0.012%", NOW);
    assert_eq!(result, ActionResult::Applied);
    assert_ne!(engine.abci_state_root(), root);
    // The largest fee that the parser takes is kept to the last digit.
    let (whale, result) = approve(&mut engine, "9223372036854775.806%", NOW);
    assert_eq!(result, ActionResult::Applied);
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let restored = dir.open();
    assert_eq!(restored.abci_state_root(), root);
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(restored)), config).unwrap();
    let builder = format_hex_20(&BUILDER);
    let ask = |kind: &str, user: &Address| {
        let user = format_hex_20(user);
        let body = format!(r#"{{"type":"{kind}","user":"{user}","builder":"{builder}"}}"#);
        http_post(server.local_addr(), "/info", &body).unwrap().body
    };
    assert_eq!(ask("maxBuilderFee", &user), "12");
    assert_eq!(ask("maxBuilderFee", &whale), "9223372036854775806");
    assert_eq!(ask("maxBuilderFee", &[1; 20]), "0");
    assert_eq!(ask("approvedBuilders", &user), format!(r#"["{builder}"]"#));
    server.stop();
}

#[test]
fn approvals_are_refused_with_the_tags_of_node_115() {
    let dir = Dir::new("approve-tags");
    let mut engine = dir.open();
    list_market(&mut engine);
    builder_balance(&mut engine, 100_000_000);
    let rejected = ActionResult::Rejected;
    // 100 bytes are read, and 101 are too many whatever they say.
    let zeros = |len: usize| format!("{}1%", "0".repeat(len - 2));
    for (fee, result) in [
        (zeros(101), rejected(0x158)),
        ("x".repeat(101), rejected(0x158)),
        ("x".repeat(100), rejected(0x13b)),
        ("0.001".into(), rejected(0x13b)),
        ("0.0001%".into(), rejected(0x13b)),
        ("-0.001%".into(), rejected(0x13b)),
        ("9223372036854775.807%".into(), rejected(0x13b)),
        ("0.001%".into(), ActionResult::Applied),
    ] {
        let (user, got) = approve(&mut engine, &fee, NOW);
        assert_eq!(got, result, "{fee}");
        let kept = (result == ActionResult::Applied).then_some(1);
        assert_eq!(engine.approved_builder_fee(&user, &BUILDER), kept, "{fee}");
    }

    // The builder needs 100 USD, but not for a removal.
    builder_balance(&mut engine, 99_999_999);
    assert_eq!(approve(&mut engine, "0.002%", NOW).1, rejected(0x138));
    assert_eq!(approve(&mut engine, "0%", NOW).1, ActionResult::Applied);
    engine.perps_mut().balances.clear();
    assert_eq!(approve(&mut engine, "0.003%", NOW).1, rejected(0x138));

    // The body names its chain and repeats the nonce.
    let (other, late) = (approval(ChainSelector::Mainnet, "0%", NOW), approval(ChainSelector::Testnet, "0%", NOW));
    let results = run(&mut engine, NOW, &[signed(&other, NOW), signed(&late, NOW + 1)]);
    assert!(matches!(results[..], [ActionResult::Rejected(_), ActionResult::Rejected(_)]));
    assert_ne!(results[0], results[1]);
    // A nonce is used once.
    let body = approval(ChainSelector::Testnet, "0%", NOW + 2);
    let results = run(&mut engine, NOW, &[signed(&body, NOW + 2), signed(&body, NOW + 2)]);
    assert!(matches!(results[..], [ActionResult::Applied, ActionResult::Rejected(_)]));
}

#[test]
fn a_user_with_more_than_ten_approvals_can_only_remove() {
    let dir = Dir::new("approve-limit");
    let mut engine = dir.open();
    list_market(&mut engine);
    builder_balance(&mut engine, i64::MAX);
    // Each body has its own signer, so the others are approved directly.
    let fill = |engine: &mut NodeEngine, fee: &str, nonce: u64, builders: std::ops::Range<u8>| {
        let body = approval(ChainSelector::Testnet, fee, nonce);
        let user = signer(&signed(&body, nonce));
        for builder in builders {
            engine.approve_builder_fee(user, [builder; 20], 7);
        }
        user
    };
    let user = fill(&mut engine, "0.005%", NOW, 0..10);
    assert_eq!(approve(&mut engine, "0.005%", NOW), (user, ActionResult::Applied));
    assert_eq!(engine.approved_builders_for_user(&user).len(), 11);

    // Not even an approval that exists can be changed at eleven.
    let user = fill(&mut engine, "0.006%", NOW, 0..10);
    engine.approve_builder_fee(user, BUILDER, 7);
    assert_eq!(approve(&mut engine, "0.006%", NOW), (user, ActionResult::Rejected(0x13c)));
    assert_eq!(engine.approved_builder_fee(&user, &BUILDER), Some(7));

    let user = fill(&mut engine, "0%", NOW, 0..10);
    engine.approve_builder_fee(user, BUILDER, 7);
    assert_eq!(approve(&mut engine, "0%", NOW), (user, ActionResult::Applied));
    assert_eq!(engine.approved_builder_fee(&user, &BUILDER), None);
    assert_eq!(engine.approved_builders_for_user(&user).len(), 10);
}

#[test]
fn an_approval_without_a_perpetual_dex_refuses_the_block() {
    let dir = Dir::new("approve-no-dex");
    let mut engine = dir.open();
    builder_balance(&mut engine, i64::MAX);
    let root = engine.abci_state_root();
    let (removal, fee) = (approval(ChainSelector::Testnet, "0%", NOW), approval(ChainSelector::Testnet, "0.001%", NOW));
    let block = encode_payload(NOW, &[signed(&removal, NOW), signed(&fee, NOW)]).unwrap();
    let error = apply(&mut engine, block).unwrap_err();
    assert_eq!(
        error.to_string(),
        "block refused: action 1: approving a builder needs a perpetual DEX"
    );
    assert_eq!((engine.latest_height(), engine.abci_state_root()), (0, root));
    assert_eq!(approve(&mut engine, "0%", NOW).1, ActionResult::Applied);
}
