//! Signed perpetual orders in blocks. They rest, reserve margin and are
//! rejected by the reconstructed #115 order path. A block with an order that
//! would trade is refused. There is no private key here, as in `block_actions`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, RwLock};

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
use hl_node::engine::{EngineError, NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use node115_assets::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_consensus::verification_primitives;
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};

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
    // #115 places orders that repeat a client ID; both rest
    // (RE-006-node115-whole-match-call).
    let repeated = orders(vec![Order { cloid: Some([5; 16]), ..bid }; 2]);
    let (_, result) = run(&mut engine, &repeated, NOW + 1, 10_000_000);
    assert_eq!(result, ActionResult::Placed(vec![Ok(102), Ok(103)]));
    assert_eq!(resting(&engine), vec![101, 102, 103, 100]);
    // The user has not approved the builder.
    let (_, result) = run(&mut engine, &encode(vec![bid], Grouping::Na, Some(fee)), NOW + 2, 10_000_000);
    assert_eq!(result, ActionResult::Rejected(0x139));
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

/// Run the binary on the checkpoint of `dir`. Gives its exit code, its errors
/// and the content of the output file, which does not exist before.
fn snapshot(dir: &Dir, flags: &[&str], out: &str) -> (Option<i32>, String, Option<String>) {
    let out = dir.0.join(out);
    let _ = fs::remove_file(&out);
    let run = Command::new(env!("CARGO_BIN_EXE_hl-node"))
        .args(["--chain", "Testnet", "compute-l4-snapshots"])
        .arg(&dir.0)
        .arg(&out)
        .args(flags)
        .output()
        .unwrap();
    let errors = String::from_utf8(run.stderr).unwrap();
    (run.status.code(), errors, fs::read_to_string(out).ok())
}

/// The lines are those of the #115 writers, not output of this code.
#[test]
fn a_snapshot_of_a_checkpoint_has_the_json_of_node_115() {
    let dir = Dir::new("snapshot");
    let mut engine = dir.open();
    list_market(&mut engine);
    let second = PerpMarket { name: "AAA".into(), ..engine.perps().markets[0].clone() };
    engine.perps_mut().markets.push(second);
    let ask = Order { cloid: Some([0xAB; 16]), ..order(false, 10_100, 1_050) };
    let (seller, result) = run(&mut engine, &orders(vec![tif(ask, TimeInForce::Alo)]), NOW, 10_000_000);
    assert_eq!(result, ActionResult::Placed(vec![Ok(100)]));
    let bids = vec![order(true, 9_900, 2_000), order(true, 10_000, 1_000), order(true, 9_900, 3_000)];
    let (buyer, _) = run(&mut engine, &orders(bids), NOW + 1, 10_000_000);
    // Fill 0.5 of the ask. Blocks cannot trade yet, so the book does it here.
    let take = InsertOrderRequest {
        oid: 999,
        user: [9; 20],
        side: Side::Bid,
        limit_px: Px(10_100),
        sz: Sz(50),
        tif: Tif::Ioc,
        reduce_only: false,
        timestamp: NOW,
        cloid: None,
        builder: None,
    };
    engine
        .books_mut()
        .insert_order(0, take, &mut UnboundedRiskOracle::default(), &mut NoopOverflowSink)
        .unwrap();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let order = |side: &str, px: &str, sz: &str, oid: u64, orig: &str, tif: &str, cloid: &str, pad: &str| {
        [
            "{".to_owned(),
            "  \"coin\": \"ABC\",".into(),
            format!("  \"side\": \"{side}\","),
            format!("  \"limitPx\": \"{px}\","),
            format!("  \"sz\": \"{sz}\","),
            format!("  \"oid\": {oid},"),
            "  \"timestamp\": 1735689600000,".into(),
            "  \"triggerCondition\": \"N/A\",".into(),
            "  \"isTrigger\": false,".into(),
            "  \"triggerPx\": \"0.0\",".into(),
            "  \"children\": [],".into(),
            "  \"isPositionTpsl\": false,".into(),
            "  \"reduceOnly\": false,".into(),
            "  \"orderType\": \"Limit\",".into(),
            format!("  \"origSz\": \"{orig}\","),
            format!("  \"tif\": \"{tif}\","),
            format!("  \"cloid\": {cloid}"),
            "}".into(),
        ]
        .join(&format!("\n{pad}"))
    };
    let all = |pad: &str| {
        [
            order("B", "1.0", "10.0", 102, "10.0", "Gtc", "null", pad),
            order("B", "0.99", "20.0", 101, "20.0", "Gtc", "null", pad),
            order("B", "0.99", "30.0", 103, "30.0", "Gtc", "null", pad),
            order("A", "1.01", "10.0", 100, "10.5", "Alo", "\"0xabababababababababababababababab\"", pad),
        ]
    };
    let [a, b, c, d] = all("        ");
    let bare = format!(
        "[\n  [\n    \"AAA\",\n    [\n      [],\n      []\n    ]\n  ],\n  [\n    \"ABC\",\n    [\n      [\n        \
         {a},\n        {b},\n        {c}\n      ],\n      [\n        {d}\n      ]\n    ]\n  ]\n]"
    );
    assert_eq!(snapshot(&dir, &[], "l4.json"), (Some(0), String::new(), Some(bare)));

    let hex = |user: Address| user.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let (seller, buyer) = (hex(seller), hex(buyer));
    let pad = "            ";
    let [a, b, c, d] = all(pad);
    let row = |user: &str, order: String| format!("          [\n{pad}\"0x{user}\",\n{pad}{order}\n          ]");
    let full = format!(
        "[\n  [\n    \"AAA\",\n    {{\n      \"book_orders\": [\n        [],\n        []\n      ],\n      \
         \"untriggered_orders\": []\n    }}\n  ],\n  [\n    \"ABC\",\n    {{\n      \"book_orders\": [\n        [\n\
         {},\n{},\n{}\n        ],\n        [\n{}\n        ]\n      ],\n      \
         \"untriggered_orders\": []\n    }}\n  ]\n]",
        row(&buyer, a),
        row(&buyer, b),
        row(&buyer, c),
        row(&seller, d),
    );
    let flags = ["--include-users", "--include-trigger-orders"];
    assert_eq!(snapshot(&dir, &flags, "l4.json"), (Some(0), String::new(), Some(full)));
}

#[test]
fn a_snapshot_that_would_be_wrong_is_not_written() {
    let dir = Dir::new("no-snapshot");
    let mut engine = dir.open();
    engine.persist_checkpoint().unwrap();
    assert_eq!(snapshot(&dir, &[], "l4.json"), (Some(0), String::new(), Some("[]".into())));

    list_market(&mut engine);
    run(&mut engine, &orders(vec![order(true, 10_000, 1_000)]), NOW, 10_000_000);
    let trigger = TriggerOrder {
        oid: 7,
        user: [1; 20],
        side: Side::Ask,
        limit_px: Px(9_000),
        sz: Sz(100),
        reduce_only: true,
        is_position_tpsl: false,
        trigger: TriggerCondition { is_market: true, trigger_px: Px(9_500), tpsl: Tpsl::Sl },
        timestamp: NOW,
        cloid: None,
        peer_oid: None,
    };
    engine.trigger_book_mut().insert(trigger);
    engine.persist_checkpoint().unwrap();
    let fails = |flags: &[&str], out: &str, reason: &str| {
        let error = format!("error: compute-l4-snapshots failed: {reason}\n");
        assert_eq!(snapshot(&dir, flags, out), (Some(4), error, None));
    };
    assert_eq!(snapshot(&dir, &[], "l4.json").0, Some(0));
    fails(&["--include-trigger-orders"], "l4.json", "local trigger orders do not record their market");

    engine.perps_mut().markets[0].sz_decimals = 7;
    engine.persist_checkpoint().unwrap();
    fails(&[], "l4.json", "ABC has more than 6 size decimals");
    engine.perps_mut().markets.clear();
    let path = engine.persist_checkpoint().unwrap().join("ledgers.bin");
    fails(&[], "l4.json", "the book of asset 0 has no market name");

    // One changed byte of the stored ledgers.
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::write(&path, bytes).unwrap();
    let (code, errors, file) = snapshot(&dir, &[], "l4.json");
    assert_eq!((code, file), (Some(4), None), "{errors}");
}

/// The expected text follows the #115 writers, not output of this code.
#[test]
fn open_orders_are_answered_in_the_json_of_node_115() {
    let dir = Dir::new("open-orders");
    let mut engine = dir.open();
    list_market(&mut engine);
    let second = PerpMarket { name: "AAA".into(), sz_decimals: 0, ..engine.perps().markets[0].clone() };
    engine.perps_mut().markets.push(second);
    let bids = vec![order(true, 9_900, 2_050), Order { cloid: Some([0xAB; 16]), ..order(true, 10_000, 1_000) }];
    let (user, result) = run(&mut engine, &orders(bids), NOW, 10_000_000);
    assert_eq!(result, ActionResult::Placed(vec![Ok(100), Ok(101)]));
    let insert = |engine: &mut NodeEngine, asset, oid, user, side, reduce_only, sz| {
        let request = InsertOrderRequest {
            oid,
            user,
            side,
            limit_px: Px(1_500_000),
            sz: Sz(sz),
            tif: Tif::Alo,
            reduce_only,
            timestamp: NOW + 5,
            cloid: None,
            builder: None,
        };
        let mut risk = UnboundedRiskOracle::default();
        engine.books_mut().insert_order(asset, request, &mut risk, &mut NoopOverflowSink).unwrap();
    };
    // Later than the others, although its ID is lower.
    insert(&mut engine, 1, 50, user, Side::Ask, true, 7);
    insert(&mut engine, 1, 200, [9; 20], Side::Ask, false, 1);
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let engine = Arc::new(RwLock::new(dir.open()));
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
    let ask = |name: &str, user: Address, more: &str| {
        let body = format!(r#"{{"type":"{name}","user":"{}"{more}}}"#, format_hex_20(&user));
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        (reply.status_code, reply.body)
    };
    let cloid = format!("0x{}", "ab".repeat(16));
    let open = [
        r#"[{"coin":"AAA","side":"A","limitPx":"1.5","sz":"7.0","oid":50,"timestamp":1735689600005,"#,
        r#""origSz":"7.0","reduceOnly":true},"#,
        r#"{"coin":"ABC","side":"B","limitPx":"1.0","sz":"10.0","oid":101,"timestamp":1735689600000,"#,
        &format!(r#""origSz":"10.0","cloid":"{cloid}"}},"#),
        r#"{"coin":"ABC","side":"B","limitPx":"0.99","sz":"20.5","oid":100,"timestamp":1735689600000,"#,
        r#""origSz":"20.5"}]"#,
    ]
    .concat();
    let full = |head: &str, reduce: bool, size: &str, tail: &str| {
        format!(
            "{{{head},\"triggerCondition\":\"N/A\",\"isTrigger\":false,\"triggerPx\":\"0.0\",\
             \"children\":[],\"isPositionTpsl\":false,\"reduceOnly\":{reduce},\"orderType\":\"Limit\",\
             \"origSz\":\"{size}\",{tail}}}"
        )
    };
    let frontend = [
        full(
            r#""coin":"AAA","side":"A","limitPx":"1.5","sz":"7.0","oid":50,"timestamp":1735689600005"#,
            true,
            "7.0",
            r#""tif":"Alo","cloid":null"#,
        ),
        full(
            r#""coin":"ABC","side":"B","limitPx":"1.0","sz":"10.0","oid":101,"timestamp":1735689600000"#,
            false,
            "10.0",
            &format!(r#""tif":"Gtc","cloid":"{cloid}""#),
        ),
        full(
            r#""coin":"ABC","side":"B","limitPx":"0.99","sz":"20.5","oid":100,"timestamp":1735689600000"#,
            false,
            "20.5",
            r#""tif":"Gtc","cloid":null"#,
        ),
    ]
    .join(",");
    for dex in ["", r#","dex":"""#, r#","dex":"ALL_DEXS""#] {
        assert_eq!(ask("openOrders", user, dex), (200, open.clone()));
        assert_eq!(ask("frontendOpenOrders", user, dex), (200, format!("[{frontend}]")));
        assert_eq!(ask("openOrders", [8; 20], dex), (200, "[]".into()));
    }
    let fails = |user: Address, dex: &str, reason: &str| {
        for name in ["openOrders", "frontendOpenOrders"] {
            let body = format!(r#"{{"error":"{name}: {reason}"}}"#);
            assert_eq!(ask(name, user, dex), (500, body));
        }
    };
    for name in ["openOrders", "frontendOpenOrders"] {
        assert_eq!(ask(name, user, r#","dex":"other""#), (500, "null".to_owned()));
    }

    // State that the rows need and that is not stored.
    insert(&mut engine.write().unwrap(), 2, 60, [7; 20], Side::Bid, false, 1);
    fails([7; 20], "", "the book of asset 2 has no market name");
    let trigger = TriggerOrder {
        oid: 7,
        user,
        side: Side::Ask,
        limit_px: Px(9_000),
        sz: Sz(100),
        reduce_only: true,
        is_position_tpsl: false,
        trigger: TriggerCondition { is_market: true, trigger_px: Px(9_500), tpsl: Tpsl::Sl },
        timestamp: NOW,
        cloid: None,
        peer_oid: None,
    };
    engine.write().unwrap().trigger_book_mut().insert(trigger);
    fails(user, "", "local trigger orders do not record their market");
    server.stop();
}
