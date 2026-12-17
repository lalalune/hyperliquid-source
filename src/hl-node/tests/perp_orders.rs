//! Signed perpetual orders in blocks. They rest, reserve margin and are
//! rejected by the reconstructed #115 order path. A block with an order that
//! would trade is refused. There is no private key here, as in `block_actions`.

use std::fs;
use std::path::PathBuf;

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{
    Builder, Cancel, CancelByCloid, Grouping, Order, OrderAction, OrderType, Quantity, TimeInForce,
    TriggerKind,
};
use action_wire::user::{ContainerMode, SignedAction};
use clearinghouse::margin_user_state::MarginTier;
use exchange::perp_trade_limits::TradeTier;
use exchange::trading::OrderError;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{EngineError, NodeBlock, NodeEngine};
use hl_node::perp_ledger::PerpMarket;
use node115_consensus::verification_primitives;

const NOW: u64 = 1_735_689_600_000;

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-perps-{label}-{}", std::process::id()));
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

fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction {
        signature,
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

/// A price in book units (10^-4 USD) and a size in lots of 0.01.
fn order(is_buy: bool, price: u64, lots: u64) -> Order {
    Order {
        asset: 0,
        is_buy,
        price: Quantity::from_atoms(price * 10_000).unwrap(),
        size: Quantity::from_atoms(lots * 1_000_000).unwrap(),
        reduce_only: false,
        order_type: OrderType::Limit(TimeInForce::Gtc),
        cloid: None,
    }
}

fn tif(order: Order, tif: TimeInForce) -> Order {
    Order { order_type: OrderType::Limit(tif), ..order }
}

fn orders(orders: Vec<Order>) -> Vec<u8> {
    let action = OrderAction::Order { orders, grouping: Grouping::Na, builder: None };
    action.encode(ContainerMode::Map).unwrap()
}

fn cancel(oids: &[u64]) -> Vec<u8> {
    let cancels = oids.iter().map(|&oid| Cancel { asset: 0, oid }).collect();
    OrderAction::Cancel { cancels, f: false }.encode(ContainerMode::Map).unwrap()
}

/// One market at 1 USD with 10x leverage.
fn list_market(engine: &mut NodeEngine) {
    let mut perps = engine.perps_mut();
    perps.markets.push(PerpMarket {
        name: "ABC".into(),
        sz_decimals: 2,
        margin_table: 50,
        oracle_px: 10_000,
        mark_px: 10_000,
    });
    let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
    perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
    perps.price_band = 0.25;
    perps.next_order_id = 100;
}

fn apply(engine: &mut NodeEngine, tx_payload: Vec<u8>) -> Result<Vec<ActionResult>, EngineError> {
    let height = engine.latest_height() + 1;
    let block =
        NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block)?;
    Ok(engine.last_action_results().to_vec())
}

/// Run one action in a block. The signer depends on the action, so it gets
/// `balance` first.
fn run(engine: &mut NodeEngine, action: &[u8], nonce: u64, balance: i64) -> (Address, ActionResult) {
    let record = signed(action, nonce);
    let user = signer(&record);
    engine.perps_mut().balances.insert(user, balance);
    let mut results = apply(engine, encode_payload(NOW, &[record]).unwrap()).unwrap();
    assert_eq!(results.len(), 1);
    (user, results.remove(0))
}

fn market(code: u64) -> Result<u64, OrderError> {
    Err(OrderError::Market { external: 0, reason: 1 << 63 | code })
}

fn resting(engine: &NodeEngine) -> Vec<u64> {
    let book = engine.books().get(&0);
    book.map_or(Vec::new(), |book| book.open_orders().iter().map(|o| o.oid).collect())
}

#[test]
fn orders_rest_until_the_margin_is_used_up() {
    let dir = Dir::new("margin");
    let mut engine = dir.open();
    list_market(&mut engine);
    // 10 USD each at 10x takes 1 USD of margin, and the account has 2.5.
    let bid = order(true, 10_000, 1_000);
    let (user, result) = run(&mut engine, &orders(vec![bid; 4]), NOW, 2_500_000);
    // Reason 3: neither of the two #115 size limits covers the order.
    // That rejection comes after the order took its ID, and it takes another.
    assert_eq!(result, ActionResult::Placed(vec![Ok(100), Ok(101), market(3), market(3)]));
    assert_eq!(engine.perps().next_order_id, 106);
    assert_eq!(resting(&engine), [100, 101]);
    let open = engine.open_orders_for_user(&user);
    assert_eq!((open.len(), open[0].0, open[0].1.limit_px.0, open[0].1.sz.0), (2, 0, 10_000, 1_000));
    assert_eq!(open[0].1.timestamp, NOW);

    // Another account has its own margin.
    let (other, result) = run(&mut engine, &orders(vec![bid]), NOW + 1, 1_000_000);
    assert_ne!(user, other);
    assert_eq!(result, ActionResult::Placed(vec![Ok(106)]));
}

#[test]
fn each_order_is_checked_on_its_own_and_an_invalid_batch_as_a_whole() {
    let dir = Dir::new("checks");
    let mut engine = dir.open();
    list_market(&mut engine);
    let ask = order(false, 10_100, 1_000);
    let (_, result) = run(&mut engine, &orders(vec![ask]), NOW, 10_000_000);
    assert_eq!(result, ActionResult::Placed(vec![Ok(100)]));

    let bid = order(true, 10_000, 1_000);
    let rows = vec![
        tif(order(true, 10_100, 1_000), TimeInForce::Alo),
        tif(bid, TimeInForce::Ioc),
        Order { reduce_only: true, ..bid },
        order(true, 10_000, 999),
        tif(bid, TimeInForce::Alo),
        Order { cloid: Some([5; 16]), ..bid },
    ];
    let (_, result) = run(&mut engine, &orders(rows), NOW, 10_000_000);
    assert_eq!(
        result,
        ActionResult::Placed(vec![
            Err(OrderError::PostOnlyCross { external: 0, bid_bits: 0, ask_bits: 1.01f64.to_bits() }),
            market(8),
            market(5),
            Err(OrderError::PerpMinimum { external: 0, limit_bits: 10f64.to_bits() }),
            Ok(105),
            Ok(106),
        ])
    );
    assert_eq!(resting(&engine), [105, 106, 100]);

    // One invalid row stops the action before any order of it is placed.
    let missing = Order { asset: 1, ..bid };
    let far = order(true, 7_000, 2_000);
    for (bad, tag) in [
        (missing, 0x64),
        (Order { size: Quantity::from_atoms(1).unwrap(), ..bid }, 0x6a),
        (Order { price: Quantity::from_atoms(1).unwrap(), ..bid }, 0x69),
        (order(true, 10_000, 0), 0x62),
        (Order { cloid: Some([0; 16]), ..bid }, 0x84),
        (Order { asset: 10_000, ..bid }, 0x67),
        (far, 0x63),
        (tif(bid, TimeInForce::LiquidationMarket), 0x85),
    ] {
        let (_, result) = run(&mut engine, &orders(vec![bid, bad]), NOW, 10_000_000);
        assert_eq!(result, ActionResult::Rejected(tag));
    }
    let (_, result) = run(&mut engine, &orders(vec![]), NOW, 0);
    assert_eq!(result, ActionResult::Rejected(0x6e));
    assert_eq!((resting(&engine).len(), engine.perps().next_order_id), (3, 107));
}

#[test]
fn a_block_that_would_trade_changes_nothing() {
    let dir = Dir::new("cross");
    let mut engine = dir.open();
    list_market(&mut engine);
    run(&mut engine, &orders(vec![order(false, 10_100, 1_000)]), NOW, 10_000_000);
    let encode = |orders, grouping, builder| {
        OrderAction::Order { orders, grouping, builder }.encode(ContainerMode::Map).unwrap()
    };
    let bid = order(true, 10_000, 1_000);
    let trigger = OrderType::Trigger {
        is_market: true,
        trigger_px: bid.price,
        tpsl: TriggerKind::StopLoss,
    };
    let fee = Builder { builder: [3; 20], fee: 1, shares: vec![] };
    // The first order of the block rests, and the second one crosses it.
    let cross = |price| vec![bid, order(false, price, 1_000)];
    for (body, reason) in [
        (orders(cross(10_000)), "an order that trades is not implemented"),
        (orders(cross(9_900)), "an order that trades is not implemented"),
        (orders(vec![Order { asset: 10_000, ..bid }]), "spot orders are not implemented"),
        (orders(vec![Order { order_type: trigger, ..bid }]), "trigger orders are not implemented"),
        (encode(vec![bid], Grouping::NormalTpsl, None), "order grouping is not implemented"),
        (encode(vec![bid], Grouping::P(1), None), "order grouping is not implemented"),
        (encode(vec![bid], Grouping::Na, Some(fee)), "builder fees on orders are not implemented"),
        (
            orders(vec![Order { cloid: Some([5; 16]), ..bid }; 2]),
            "order not inserted: Book(DuplicateCloid([5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5]))",
        ),
    ] {
        let bad = signed(&body, NOW);
        let good = orders(vec![bid]);
        let good = signed(&good, NOW);
        for user in [signer(&bad), signer(&good)] {
            engine.perps_mut().balances.insert(user, 10_000_000);
        }
        let (root, height) = (engine.abci_state_root(), engine.latest_height());
        let payload = encode_payload(NOW, &[good, bad]).unwrap();
        let error = apply(&mut engine, payload).unwrap_err().to_string();
        assert_eq!(error, format!("block refused: action 1: {reason}"));
        assert_eq!((engine.abci_state_root(), engine.latest_height()), (root, height));
        assert_eq!((resting(&engine), engine.perps().next_order_id), (vec![100], 101));
    }
    // The refused blocks used no nonce.
    let (_, result) = run(&mut engine, &orders(vec![bid]), NOW, 10_000_000);
    assert_eq!(result, ActionResult::Placed(vec![Ok(101)]));
}

#[test]
fn restarts_between_blocks_do_not_change_the_results() {
    let (one, two) = (Dir::new("straight"), Dir::new("restarted"));
    let (mut straight, mut restarted) = (one.open(), two.open());
    list_market(&mut straight);
    list_market(&mut restarted);
    let cloid = |order| Order { cloid: Some([6; 16]), ..order };
    let bodies = [
        orders(vec![cloid(order(true, 10_000, 1_000)), order(true, 9_900, 2_000)]),
        // Not the signer's order, so this must leave it and its margin alone.
        cancel(&[100]),
        orders(vec![order(false, 10_200, 3_000), order(false, 9_950, 1_100)]),
        OrderAction::CancelByCloid { cancels: vec![CancelByCloid { asset: 0, cloid: [6; 16] }], f: false }
            .encode(ContainerMode::Map)
            .unwrap(),
        orders(vec![order(true, 9_800, 1_500); 3]),
    ];
    let mut users = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        // The third block crosses the first. Both engines must refuse it.
        if index == 2 {
            let payload = encode_payload(NOW, &[signed(body, NOW)]).unwrap();
            for engine in [&mut straight, &mut restarted] {
                engine.perps_mut().balances.insert(signer(&signed(body, NOW)), 9_000_000);
                apply(engine, payload.clone()).unwrap_err();
            }
        } else {
            let was = run(&mut straight, body, NOW, 4_000_000);
            assert_eq!(was, run(&mut restarted, body, NOW, 4_000_000));
            users.push(was.0);
        }
        restarted.persist_checkpoint().unwrap();
        drop(restarted);
        restarted = two.open();
        assert_eq!(restarted.abci_state_root(), straight.abci_state_root(), "block {index}");
        assert_eq!(restarted.perps(), straight.perps());
    }
    // 3,000 lots for 29.8 USD at 10x. #115 multiplies the lots by the truncated
    // average price, 9,933. Then two of 14.7 USD, and the third does not fit.
    let held = [users[0], users[3]].map(|user| restarted.perps().reserved_margin(&user));
    assert_eq!(held, [2_979_900, 2_940_000]);
    assert_eq!(resting(&restarted), [100, 101, 102, 103]);
}
