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
use action_wire::user::{ContainerMode, SignedAction};
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{EngineError, NodeBlock, NodeEngine};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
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
    };
    let mut risk = UnboundedRiskOracle::default();
    engine.books_mut().insert_order(ASSET, request, &mut risk, &mut NoopOverflowSink).unwrap();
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
    let results = run(
        &mut engine,
        NOW,
        &[
            noop,
            expired,
            last_moment,
            at(NOW + DAY),
            at(NOW + DAY + 1),
            at(NOW - 2 * DAY),
            at(NOW - 2 * DAY - 1),
        ],
    );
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
    place(&mut engine, signer(&one), 1, None);
    engine.trigger_book_mut().insert(TriggerOrder {
        oid: 8,
        user: [1; 20],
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
    let (fast, trigger) = (cancel(&[1], true), cancel(&[8], false));
    let vault = SignedAction { vault_address: Some([3; 20]), ..one };
    for (bad, reason) in [
        (signed(&order, NOW), "action 1: order is not implemented"),
        (signed(&fast, NOW), "action 1: cancel is not implemented"),
        (signed(&trigger, NOW), "action 1: cancelling a trigger order is not implemented"),
        (vault, "action 1: acting for another account is not implemented"),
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

    assert_eq!(apply(&mut engine, valid).unwrap(), [ActionResult::Cancelled(vec![Ok(1)])]);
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
