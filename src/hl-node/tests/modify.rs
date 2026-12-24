//! `modify` and `batchModify` as signed actions in a block, and across a
//! restart.

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{
    Modification, Order, OrderAction, OrderId, OrderType, Quantity, TimeInForce, TriggerKind,
};
use action_wire::user::{ContainerMode, SignedAction};
use clearinghouse::margin_user_state::MarginTier;
use exchange::perp_trade_limits::TradeTier;
use exchange::trading::OrderError;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{EngineError, NodeBlock, NodeEngine};
use hl_node::perp_ledger::PerpMarket;
use node115_assets::Side;
use node115_assets::qtys::{Px, Sz};
use node115_consensus::verification_primitives;
use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};

const NOW: u64 = 1_735_689_600_000;

/// No private key: the signature is fixed, and recovers to some address.
fn signed(action: &[u8]) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce: NOW, expires_after: None }
}

fn signer(action: &[u8]) -> Address {
    let curve = &verification_primitives().curve;
    signed(action).recover_named_signer(ChainSelector::Testnet, curve).unwrap()
}

fn row(oid: u64, price: u64) -> Modification {
    let order = Order {
        asset: 0,
        is_buy: true,
        price: Quantity::from_atoms(price * 10_000).unwrap(),
        size: Quantity::from_atoms(1_100_000_000).unwrap(),
        reduce_only: false,
        order_type: OrderType::Limit(TimeInForce::Gtc),
        cloid: None,
    };
    Modification { oid: OrderId::Numeric(oid), order }
}

fn modify(modification: Modification, a: bool) -> Vec<u8> {
    OrderAction::Modify { modification, a }.encode(ContainerMode::Map).unwrap()
}

fn batch(modifies: Vec<Modification>, a: bool) -> Vec<u8> {
    OrderAction::BatchModify { modifies, a }.encode(ContainerMode::Map).unwrap()
}

fn apply(engine: &mut NodeEngine, bodies: &[Vec<u8>]) -> Result<Vec<ActionResult>, EngineError> {
    let actions: Vec<_> = bodies.iter().map(|body| signed(body)).collect();
    let height = engine.latest_height() + 1;
    engine.apply_block(NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload: encode_payload(NOW, &actions).unwrap(),
        evm_kvs_writes: vec![],
    })?;
    Ok(engine.last_action_results().to_vec())
}

#[test]
fn replaced_orders_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("hl-modify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    // The signer depends on the action, so one action places and replaces. With
    // `a` the first row needs no old order, and the second replaces the first.
    let rows = vec![row(7, 9_900), row(100, 9_800), row(7, 9_700)];
    let bodies = [batch(rows, true), modify(row(8, 9_600), true), modify(row(101, 9_500), false)];
    let users = bodies.each_ref().map(|body| signer(body));

    let mut engine = open();
    let refused = apply(&mut engine, &bodies[..1]).unwrap_err().to_string();
    assert_eq!(refused, "block refused: action 0: batchModify is not implemented");
    let refused = apply(&mut engine, &bodies[1..]).unwrap_err().to_string();
    assert_eq!(refused, "block refused: action 0: modify is not implemented");

    let mut perps = engine.perps_mut();
    let (name, margin_table) = ("ABC".into(), 50);
    perps.markets.push(PerpMarket { name, sz_decimals: 2, margin_table, oracle_px: 10_000, mark_px: 10_000 });
    let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
    perps.margin_tables.insert(margin_table, vec![TradeTier { margin, cap: None }]);
    perps.price_band = 0.25;
    perps.next_order_id = 100;
    // Enough for one order of 11 lots at 10x, but not for two.
    perps.balances = users.map(|user| (user, 1_500_000)).into();
    drop(perps);

    let root = engine.abci_state_root();
    let order = row(0, 9_900).order;
    let spot = Order { asset: 10_000, ..order };
    let order_type =
        OrderType::Trigger { is_market: true, trigger_px: order.price, tpsl: TriggerKind::StopLoss };
    let trigger = Order { order_type, ..order };
    for (order, reason) in [
        (spot, "spot orders are not implemented"),
        (trigger, "trigger orders are not implemented"),
    ] {
        let bad = Modification { order, ..row(7, 9_900) };
        for body in [modify(bad, true), batch(vec![row(7, 9_900), bad], true)] {
            let refused = apply(&mut engine, &[bodies[0].clone(), body]).unwrap_err().to_string();
            assert_eq!(refused, format!("block refused: action 1: {reason}"));
            assert_eq!(engine.abci_state_root(), root);
        }
    }

    let trigger = TriggerOrder {
        oid: 500,
        user: users[0],
        side: Side::Bid,
        limit_px: Px(1),
        sz: Sz(1),
        reduce_only: false,
        is_position_tpsl: false,
        trigger: TriggerCondition { is_market: true, trigger_px: Px(1), tpsl: Tpsl::Sl },
        timestamp: 1,
        cloid: None,
        peer_oid: None,
    };
    for body in [modify(row(500, 9_900), true), batch(vec![row(7, 9_900), row(500, 9_900)], true)] {
        // Only the acting account's own trigger order refuses the block, and
        // the signer depends on the action.
        engine.trigger_book_mut().insert(TriggerOrder { user: signer(&body), ..trigger.clone() });
        engine.perps_mut().balances.insert(signer(&body), 1_500_000);
        let refused = apply(&mut engine, &[body]).unwrap_err().to_string();
        assert_eq!(refused, "block refused: action 0: modifying a trigger order is not implemented");
    }

    let results = apply(&mut engine, &bodies).unwrap();
    let no_margin = Err(OrderError::Status(0x3d));
    assert_eq!(
        results,
        [
            ActionResult::Placed(vec![Ok(100), Ok(101), no_margin]),
            ActionResult::Applied,
            // The order of another account.
            ActionResult::Rejected(0x3b),
        ]
    );
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let engine = open();
    assert_eq!(engine.abci_state_root(), root);
    let open_orders = |user| {
        let orders = engine.open_orders_for_user(user);
        orders.iter().map(|(_, order)| order.limit_px.0).collect::<Vec<_>>()
    };
    assert_eq!(users.each_ref().map(open_orders), [vec![9_800], vec![9_600], vec![]]);
    // 11 USD at 10x, and less for the lower price.
    let held = users.map(|user| engine.perps().reserved_margin(&user));
    assert_eq!(held, [1_078_000, 1_056_000, 0]);
    let _ = std::fs::remove_dir_all(&dir);
}
