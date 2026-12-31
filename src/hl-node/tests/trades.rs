//! Blocks in which perpetual orders trade. There is no private key here, so
//! each action has a signer of its own, as in `block_actions`.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::orders::{Grouping, Order, OrderAction, OrderType, Quantity, TimeInForce};
use action_wire::user::{ContainerMode, DataMode, L1Action, SignedAction, UserAction, UserSignedAction};
use clearinghouse::margin_user_state::MarginTier;
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::fee_tiers::FeeTiers;
use hl_node::funding::Funding;
use hl_node::engine::{EngineError, NodeBlock, NodeEngine};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use hl_node::trades::{TradeTerms, Trading};
use node115_assets::Side;
use node115_assets::qtys::{NoopOverflowSink, Px, Sz};
use node115_base::bucket_guard::BucketGuard;
use node115_consensus::verification_primitives;
use node115_fees::selection::{MmRow, StakeRow, VipRow};
use node115_orderbook::matching::{InsertOrderRequest, UnboundedRiskOracle};
use node115_orderbook::tif_name_codec::Tif;
use node115_orderbook::trigger::{Tpsl, TriggerCondition, TriggerOrder};
use node115_staking::delegation::UserDelegation;
use node115_staking::jailing::JailingTime;

/// The start of an hour.
const NOW: u64 = 1_735_689_600_000;
const HOUR: u64 = 3_600_000;
const FEES: Address = [9; 20];

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-trades-{label}-{}", std::process::id()));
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
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce, expires_after: None }
}

fn signer(record: &SignedAction<'_>) -> Address {
    record.recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve).unwrap()
}

/// 1,000 lots at 10,000 are 10 USD.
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

fn orders(orders: Vec<Order>) -> Vec<u8> {
    let action = OrderAction::Order { orders, grouping: Grouping::Na, builder: None };
    action.encode(ContainerMode::Map).unwrap()
}

/// One market at 1 USD with 10x leverage. Fees are 0.0005 and 0.0001.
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
    let terms = TradeTerms {
        fee_rates: [0.0005, 0.0001],
        quote_price: 1.0,
        fee_shares: vec![],
        fee_remainder: FEES,
        max_withdraw_leverage: 10,
    };
    perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(HOUR)));
}

/// A block of these actions, whose signers get 10 USD first.
fn apply(engine: &mut NodeEngine, time: u64, bodies: &[Vec<u8>]) -> Result<Vec<Address>, EngineError> {
    let records: Vec<_> = bodies.iter().map(|body| signed(body, time)).collect();
    let users: Vec<_> = records.iter().map(signer).collect();
    for user in &users {
        engine.perps_mut().balances.entry(*user).or_insert(10_000_000);
    }
    let height = engine.latest_height() + 1;
    let tx_payload = encode_payload(time, &records).unwrap();
    engine.apply_block(NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] })?;
    for result in engine.last_action_results() {
        assert!(matches!(result, ActionResult::Placed(rows) if rows.iter().all(Result::is_ok)), "{result:?}");
    }
    Ok(users)
}

fn size(engine: &NodeEngine, user: &Address) -> i64 {
    engine.perps().trading.as_ref().unwrap().position(user, 0).map_or(0, |held| held.size)
}

/// An error with this text that leaves the state as it was.
fn refused(engine: &mut NodeEngine, time: u64, bodies: &[Vec<u8>], reason: &str) {
    // The balances of new signers come first.
    let _ = apply(engine, time, bodies).unwrap_err();
    let (root, height, perps) = (engine.abci_state_root(), engine.latest_height(), engine.perps().clone());
    let error = apply(engine, time, bodies).unwrap_err().to_string();
    assert!(error.contains(reason), "{error}");
    assert_eq!((engine.abci_state_root(), engine.latest_height()), (root, height));
    assert_eq!(*engine.perps(), perps);
}

#[test]
fn trades_are_the_same_with_restarts_between_blocks() {
    let (one, two) = (Dir::new("straight"), Dir::new("restarted"));
    let (mut straight, mut restarted) = (one.open(), two.open());
    list_market(&mut straight);
    list_market(&mut restarted);
    let blocks = [
        // The second action trades with the first.
        vec![orders(vec![order(false, 10_000, 3_000)]), orders(vec![order(true, 10_000, 2_000), order(false, 10_200, 3_000)])],
        // Takes the 1,000 that are left, and half of the offer. The other half
        // flips the position of its owner in the next block.
        vec![orders(vec![order(true, 10_200, 2_500)])],
        vec![orders(vec![order(true, 10_200, 1_600)]), orders(vec![order(false, 9_900, 1_100)])],
    ];
    let mut users = Vec::new();
    for (time, block) in (NOW..).step_by(700).zip(&blocks) {
        let was = apply(&mut straight, time, block).unwrap();
        assert_eq!(was, apply(&mut restarted, time, block).unwrap());
        users.extend(was);
        restarted.persist_checkpoint().unwrap();
        drop(restarted);
        restarted = two.open();
        assert_eq!(restarted.abci_state_root(), straight.abci_state_root());
        assert_eq!(restarted.perps(), straight.perps());
    }
    let sizes: Vec<_> = users.iter().map(|user| size(&restarted, user)).collect();
    // The offer had 1,500 left for 1,600, so 100 of that bid rested and then
    // traded with the last action.
    assert_eq!(sizes, [-3_000, -1_000, 2_500, 1_600, -100]);
    let perps = restarted.perps();
    assert_eq!(perps.balances.values().sum::<i64>(), 50_000_000);
    // In units of 0.01 USD: 2,000 at 1 and 3,000 at 1.02.
    let trading = perps.trading.as_ref().unwrap();
    assert_eq!(trading.volume(&users[1]), 2_000 + 3_060);
    // 0.0006 of all trades: 30, 30.6 and 1.02 USD.
    assert_eq!((trading.fee_value(), perps.balances[&FEES]), (36_972, 36_972));
}

#[test]
fn a_position_is_answered_over_http_after_a_restart() {
    let dir = Dir::new("info");
    let mut engine = dir.open();
    list_market(&mut engine);
    let trade = [orders(vec![order(false, 10_000, 1_000)]), orders(vec![order(true, 10_000, 1_000)])];
    let users = apply(&mut engine, NOW, &trade).unwrap();
    engine.perps_mut().markets[0].mark_px = 9_000;
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(dir.open())), config).unwrap();
    let ask = |dex: &str| {
        let user: String = users[1].iter().map(|byte| format!("{byte:02x}")).collect();
        let body = format!(r#"{{"type":"clearinghouseState","user":"0x{user}"{dex}}}"#);
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        (reply.status_code, reply.body)
    };
    // 10 USD paid for 9, and a fee of 0.005 from 10 USD of cash.
    let summary = r#"{"accountValue":"8.995","totalNtlPos":"9.0","totalRawUsd":"-0.005","totalMarginUsed":"0.9"}"#;
    let expected = [
        r#"{"marginSummary":"#,
        summary,
        r#","crossMarginSummary":"#,
        summary,
        r#","crossMaintenanceMarginUsed":"0.45","withdrawable":"8.095","assetPositions":[{"type":"oneWay","#,
        r#""position":{"coin":"ABC","szi":"10.0","leverage":{"type":"cross","value":10},"entryPx":"1.0","#,
        r#""positionValue":"9.0","unrealizedPnl":"-1.0","returnOnEquity":"-1.0","liquidationPx":"0.0005263158","#,
        r#""marginUsed":"0.9","maxLeverage":10,"#,
        r#""cumFunding":{"allTime":"0.0","sinceOpen":"0.0","sinceChange":"0.0"}}}],"time":1735689600000}"#,
    ];
    assert_eq!(ask(""), (200, expected.concat()));
    assert_eq!(ask(r#","dex":"""#), ask(""));
    assert_eq!(ask(r#","dex":"xyz""#), (500, "null".into()));
    server.stop();
}

/// The replies to the requests of these names are the nested values of `webData2`
/// (RE-015-i3921-web-data-state-115).
#[test]
fn web_data2_has_the_position_and_the_open_order_of_a_user() {
    let dir = Dir::new("web-data-2");
    let mut engine = dir.open();
    list_market(&mut engine);
    {
        // `meta` needs a built-in margin table.
        let mut perps = engine.perps_mut();
        perps.margin_tables.clear();
        perps.markets[0].margin_table = 10;
    }
    let trade = [orders(vec![order(false, 10_000, 1_000)]), orders(vec![order(true, 10_000, 1_500)])];
    let users = apply(&mut engine, NOW, &trade).unwrap();
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(dir.open())), config).unwrap();
    let user: String = users[1].iter().map(|byte| format!("{byte:02x}")).collect();
    let ask = |name: &str| {
        let body = format!(r#"{{"type":"{name}","user":"0x{user}"}}"#);
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(reply.status_code, 200, "{name}: {}", reply.body);
        reply.body
    };
    let [state, open, meta] = ["clearinghouseState", "frontendOpenOrders", "meta"].map(ask);
    assert!(state.contains(r#""coin":"ABC","szi":"10.0""#), "{state}");
    assert!(open.contains(r#""coin":"ABC","side":"B","limitPx":"1.0","sz":"5.0""#), "{open}");
    let expected = format!(
        r#"{{"clearinghouseState":{state},"leadingVaults":[],"totalVaultEquity":"0.0","openOrders":{open},"agentAddress":null,"agentValidUntil":null,"cumLedger":"0.0","meta":{meta},"assetCtxs":[],"serverTime":{NOW},"isVault":false,"user":"0x{user}","twapStates":[]}}"#
    );
    assert_eq!(ask("webData2"), expected);
    server.stop();
}

#[test]
fn a_block_that_needs_missing_state_changes_nothing() {
    let dir = Dir::new("refused");
    let mut engine = dir.open();
    list_market(&mut engine);
    let trade = [orders(vec![order(false, 10_000, 1_000)]), orders(vec![order(true, 10_000, 1_000)])];
    let users = apply(&mut engine, NOW, &trade).unwrap();
    assert_eq!([size(&engine, &users[0]), size(&engine, &users[1])], [-1_000, 1_000]);

    // The hour before its end is fine, and then the positions need funding.
    let rest = [orders(vec![order(true, 9_000, 2_000)])];
    apply(&mut engine, NOW + HOUR - 1, &rest).unwrap();
    refused(&mut engine, NOW + HOUR, &rest, "funding of open positions needs its terms");

    // A valid position is priced below. An out-of-range mark still
    // refuses the whole block, preserving the root and the accounts.
    engine.perps_mut().balances.insert(users[0], 200_000_000);
    engine.perps_mut().markets[0].mark_px = u64::MAX;
    let approve = builder_request(users[0], NOW + HOUR - 1);
    refused(&mut engine, NOW + HOUR - 1, &[approve], "builder position mark out of range");
}

fn builder_request(builder: Address, nonce: u64) -> Vec<u8> {
    let action = UserAction::ApproveBuilderFee { max_fee_rate: "0.001%", builder, nonce };
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let action = UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action };
    action.encode(ContainerMode::Map, DataMode::Binary).unwrap()
}

/// RE-010-i11358-builder-value. The short removes 10 USD from the
/// builder's cash at the mark, including for a signed approval after a fill.
#[test]
fn a_builder_with_a_short_is_approved_at_the_value_threshold() {
    let dir = Dir::new("builder-short");
    let mut engine = dir.open();
    list_market(&mut engine);
    let trade = [orders(vec![order(false, 10_000, 1_000)]), orders(vec![order(true, 10_000, 1_000)])];
    let builder = apply(&mut engine, NOW, &trade).unwrap()[0];
    assert_eq!(size(&engine, &builder), -1_000);
    assert_eq!(engine.perps().markets[0].mark_px, 10_000);

    for (cash, expected) in [
        (109_999_999, ActionResult::Rejected(0x138)),
        (110_000_000, ActionResult::Applied),
        (200_000_000, ActionResult::Applied),
    ] {
        let height = engine.latest_height() + 1;
        let nonce = NOW + height;
        let body = builder_request(builder, nonce);
        let record = signed(&body, nonce);
        let user = signer(&record);
        engine.perps_mut().balances.insert(builder, cash);
        let tx_payload = encode_payload(nonce, &[record]).unwrap();
        engine.apply_block(NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }).unwrap();
        assert_eq!(engine.last_action_results(), std::slice::from_ref(&expected), "{cash}");
        let fee = (expected == ActionResult::Applied).then_some(1);
        assert_eq!(engine.approved_builder_fee(&user, &builder), fee);
        let root = engine.abci_state_root();
        engine.persist_checkpoint().unwrap();
        drop(engine);
        engine = dir.open();
        assert_eq!(engine.abci_state_root(), root);
        assert_eq!(engine.approved_builder_fee(&user, &builder), fee);
        assert_eq!(engine.perps().balances[&builder], cash);
        assert_eq!(size(&engine, &builder), -1_000);
    }
}

#[test]
fn a_closed_position_with_trigger_orders_refuses_the_block() {
    let dir = Dir::new("triggers");
    let mut engine = dir.open();
    list_market(&mut engine);
    // The second action buys 1,000 and offers 2,000, which can flip it.
    let open = [
        orders(vec![order(false, 10_000, 1_000)]),
        orders(vec![order(true, 10_000, 1_000), order(false, 10_100, 2_000)]),
    ];
    let users = apply(&mut engine, NOW, &open).unwrap();
    let trigger = TriggerOrder {
        oid: 7,
        user: users[1],
        side: Side::Ask,
        limit_px: Px(9_000),
        sz: Sz(1_000),
        reduce_only: true,
        is_position_tpsl: false,
        trigger: TriggerCondition { trigger_px: Px(9_000), is_market: true, tpsl: Tpsl::Sl },
        timestamp: NOW,
        cloid: None,
        peer_oid: None,
    };
    engine.trigger_book_mut().insert(trigger);
    refused(&mut engine, NOW + 1, &[orders(vec![order(true, 10_100, 1_500)])], "trigger orders of a closed position");
    // Closing only a part does not touch them.
    let body = [orders(vec![order(true, 10_100, 999)])];
    let user = apply(&mut engine, NOW + 1, &body).unwrap()[0];
    assert_eq!([size(&engine, &users[1]), size(&engine, &user)], [1, 999]);
}

#[test]
fn register_referrer_needs_fee_credit_and_preserves_code_ownership_on_restart() {
    let dir = Dir::new("register-referrer");
    let mut engine = dir.open();
    list_market(&mut engine);
    let body = L1Action::RegisterReferrer { code: "Café" }.encode(ContainerMode::Map).unwrap();
    let first = signed(&body, NOW + 1);
    let second = signed(&body, NOW + 2);
    let trade = orders(vec![order(true, 10_000, 2_000_000)]);
    let taker = signed(&trade, NOW);
    // Each resting order earns exactly 1,000,000 units of fee credit.
    for (oid, user) in [(50, signer(&first)), (51, signer(&second))] {
        engine.perps_mut().balances.insert(user, 1_000_000_000_000);
        let ask = InsertOrderRequest {
            oid,
            user,
            side: Side::Ask,
            limit_px: Px(10_000),
            sz: Sz(1_000_000),
            tif: Tif::Gtc,
            reduce_only: false,
            timestamp: NOW,
            cloid: None,
            builder: None,
        };
        let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
        engine.books_mut().insert_order(0, ask, risk, sink).unwrap();
    }
    engine.perps_mut().balances.insert(signer(&taker), 1_000_000_000_000);
    let block = |height, actions: &[SignedAction<'_>]| NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload: encode_payload(NOW + height, actions).unwrap(),
        evm_kvs_writes: vec![],
    };
    let root = engine.apply_block(block(1, &[taker, first])).unwrap();
    assert!(matches!(engine.last_action_results(), [ActionResult::Placed(_), ActionResult::Applied]));
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut restored = dir.open();
    assert_eq!(restored.abci_state_root(), root);
    restored.apply_block(block(2, &[second, signed(&body, NOW + 1)])).unwrap();
    assert_eq!(restored.last_action_results(), [ActionResult::Rejected(0xa7), ActionResult::Rejected(0xcd)]);
}

#[test]
fn set_referrer_refuses_just_the_missing_code_and_charges_the_nonce() {
    let dir = Dir::new("missing-referrer");
    let mut engine = dir.open();
    let body = L1Action::SetReferrer { code: "absent" }.encode(ContainerMode::Map).unwrap();
    let user = signer(&signed(&body, NOW));
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    let tx_payload = encode_payload(NOW, &[signed(&body, NOW), signed(&body, NOW)]).unwrap();
    engine.apply_block(NodeBlock { height: 1, round: 1, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }).unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Rejected(0xa6), ActionResult::Rejected(0xcd)]);
}

#[test]
fn set_referrer_connects_a_new_code_to_the_fee_reader_after_restart() {
    let dir = Dir::new("assigned-referrer");
    let mut engine = dir.open();
    list_market(&mut engine);
    engine.referral_terms_mut().bucket_millis = 86_400_000;
    let mut tiers = FeeTiers::default();
    tiers.referral_discount = 0.25;
    engine.perps_mut().trading.as_mut().unwrap().fee_tiers = Some(tiers);
    let registration = L1Action::RegisterReferrer { code: "CODE" }.encode(ContainerMode::Map).unwrap();
    let assignment = L1Action::SetReferrer { code: "CODE" }.encode(ContainerMode::Map).unwrap();
    let owner = signer(&signed(&registration, NOW));
    let user = signer(&signed(&assignment, NOW));
    let trade = orders(vec![order(true, 10_000, 1_000_000)]);
    for account in [owner, user, signer(&signed(&trade, NOW))] {
        engine.perps_mut().balances.insert(account, 1_000_000_000_000);
    }
    let ask = InsertOrderRequest {
        oid: 50,
        user: owner,
        side: Side::Ask,
        limit_px: Px(10_000),
        sz: Sz(1_000_000),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: NOW,
        cloid: None,
        builder: None,
    };
    engine.books_mut().insert_order(0, ask, &mut UnboundedRiskOracle::default(), &mut NoopOverflowSink).unwrap();
    let records = [&trade, &registration, &assignment].map(|body| signed(body, NOW));
    let tx_payload = encode_payload(NOW, &records).unwrap();
    let block = NodeBlock { height: 1, round: 1, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    let root = engine.apply_block(block).unwrap();
    assert_eq!(engine.last_action_results()[1..], [ActionResult::Applied, ActionResult::Applied]);
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let mut restored = dir.open();
    assert_eq!(restored.abci_state_root(), root);
    let tx_payload = encode_payload(NOW + 1, &[signed(&assignment, NOW)]).unwrap();
    restored.apply_block(NodeBlock { height: 2, round: 2, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }).unwrap();
    assert_eq!(restored.last_action_results(), [ActionResult::Rejected(0xcd)]);
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(restored)), config).unwrap();
    for (who, value) in [(owner, "0.0"), (user, "0.25")] {
        let address = hl_node::engine::format_hex_20(&who);
        let body = format!(r#"{{"type":"userFees","user":"{address}"}}"#);
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(reply.status_code, 200);
        assert!(reply.body.contains(&format!(r#""activeReferralDiscount":"{value}""#)), "{}", reply.body);
    }
    server.stop();
}

#[test]
fn claim_rewards_rejects_an_empty_ledger_and_consumes_the_nonce() {
    let dir = Dir::new("empty-reward");
    let mut engine = dir.open();
    let body = L1Action::ClaimRewards {}.encode(ContainerMode::Map).unwrap();
    let action = signed(&body, NOW);
    let user = signer(&action);
    engine.credit_spot_user_balance(user, 0, 0).unwrap();
    let tx_payload = encode_payload(NOW, &[action, signed(&body, NOW)]).unwrap();
    let block = NodeBlock { height: 1, round: 1, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    let root = engine.apply_block(block).unwrap();
    assert_eq!(engine.last_action_results(), [ActionResult::Rejected(0xaa), ActionResult::Rejected(0xcd)]);
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut restored = dir.open();
    assert_eq!(restored.abci_state_root(), root);
    let tx_payload = encode_payload(NOW + 1, &[signed(&body, NOW)]).unwrap();
    restored.apply_block(NodeBlock { height: 2, round: 2, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }).unwrap();
    assert_eq!(restored.last_action_results(), [ActionResult::Rejected(0xcd)]);
}

#[test]
fn a_scheduled_cancel_is_the_same_after_a_restart() {
    let schedule = L1Action::ScheduleCancel { time: Some(NOW + 16_000) }.encode(ContainerMode::Map).unwrap();
    let record = signed(&schedule, NOW + 10_000);
    let user = signer(&record);
    // 1,000,000 USD, the volume that the action needs.
    let trade = [orders(vec![order(true, 10_000, 100_000_000)])];
    let (one, two) = (Dir::new("schedule"), Dir::new("schedule-restarted"));
    let (mut straight, mut restarted) = (one.open(), two.open());
    for engine in [&mut straight, &mut restarted] {
        list_market(engine);
        engine.perps_mut().balances.insert(user, 1_000_000_000_000);
        engine.perps_mut().balances.insert(signer(&signed(&trade[0], NOW)), 1_000_000_000_000);
        for (oid, limit_px, sz) in [(50, 10_000, 100_000_000), (51, 10_500, 2_000)] {
            let request = InsertOrderRequest {
                oid,
                user,
                side: Side::Ask,
                limit_px: Px(limit_px),
                sz: Sz(sz),
                tif: Tif::Gtc,
                reduce_only: false,
                timestamp: NOW,
                cloid: None,
                builder: None,
            };
            let (risk, sink) = (&mut UnboundedRiskOracle::default(), &mut NoopOverflowSink);
            engine.books_mut().insert_order(0, request, risk, sink).unwrap();
        }
        apply(engine, NOW, &trade).unwrap();
    }
    let block = |engine: &mut NodeEngine, time, records: &[SignedAction<'_>]| {
        let height = engine.latest_height() + 1;
        let tx_payload = encode_payload(time, records).unwrap();
        engine.apply_block(NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] })
    };
    let orders = |engine: &NodeEngine| engine.books().get(&0).unwrap().open_order_count(&user);

    // Without the period of begin-block work the cancel could never run.
    let error = block(&mut straight, NOW + 10_000, std::slice::from_ref(&record)).unwrap_err().to_string();
    assert!(error.contains("scheduleCancel is not implemented"), "{error}");
    for engine in [&mut straight, &mut restarted] {
        engine.begin_block_guard_mut().bucket_millis = 10_000;
        let before = engine.abci_state_root();
        block(engine, NOW + 10_000, std::slice::from_ref(&record)).unwrap();
        assert_eq!(*engine.last_action_results(), [ActionResult::Applied]);
        assert_ne!(engine.abci_state_root(), before);
    }
    for (time, left) in [(NOW + 19_999, 1), (NOW + 20_000, 0)] {
        restarted.persist_checkpoint().unwrap();
        drop(restarted);
        restarted = two.open();
        assert_eq!(block(&mut straight, time, &[]).unwrap(), block(&mut restarted, time, &[]).unwrap());
        assert_eq!([orders(&straight), orders(&restarted)], [left; 2]);
    }

    // Nor without the volumes.
    straight.perps_mut().trading = None;
    let record = signed(&schedule, NOW + 20_001);
    straight.perps_mut().balances.insert(signer(&record), 1);
    let error = block(&mut straight, NOW + 20_001, &[record]).unwrap_err().to_string();
    assert!(error.contains("scheduleCancel is not implemented"), "{error}");
}

#[test]
fn funding_is_the_same_with_restarts_between_blocks() {
    let (one, two) = (Dir::new("funding"), Dir::new("funding-restarted"));
    let (mut straight, mut restarted) = (one.open(), two.open());
    let trade = [orders(vec![order(false, 10_100, 3_000)]), orders(vec![order(true, 10_100, 1_500), order(true, 10_050, 2_000)])];
    let mut users = Vec::new();
    for engine in [&mut straight, &mut restarted] {
        list_market(engine);
        engine.begin_block_guard_mut().bucket_millis = 1_000;
        let funding = Funding::new(BucketGuard::new(5_000), 10_000_000, true, 0.0005);
        engine.perps_mut().trading.as_mut().unwrap().funding = Some(funding);
        users = apply(engine, NOW + 5_000, &trade).unwrap();
    }
    let samples = |engine: &NodeEngine| {
        engine.perps().trading.as_ref().unwrap().funding.as_ref().unwrap().samples(0).len()
    };
    // The book was empty in the begin-block work of the first block.
    assert_eq!(samples(&straight), 0);
    for (time, count) in [(NOW + 9_999, 0), (NOW + 10_000, 1), (NOW + 15_000, 2), (NOW + HOUR, 1)] {
        restarted.persist_checkpoint().unwrap();
        drop(restarted);
        restarted = two.open();
        let height = straight.latest_height() + 1;
        let tx_payload = encode_payload(time, &[]).unwrap();
        let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
        let before = users.iter().map(|user| straight.perps().balances[user]).collect::<Vec<_>>();
        assert_eq!(straight.apply_block(block.clone()).unwrap(), restarted.apply_block(block).unwrap());
        assert_eq!(samples(&restarted), count);
        let after = users.iter().map(|user| restarted.perps().balances[user]).collect::<Vec<_>>();
        // Both prices are above the oracle price: 1.005 bid is 0.005 above it.
        // Less 0.0005, the rate is 0.0045 / 8 of 15 USD, which longs pay.
        let paid = if time == NOW + HOUR { 8_437 } else { 0 };
        assert_eq!([after[0] - before[0], before[1] - after[1]], [paid; 2]);
    }
}

#[test]
fn fees_follow_the_volume_of_earlier_days_and_the_stake() {
    const DAY: u64 = 24 * HOUR;
    let (one, two) = (Dir::new("tiers"), Dir::new("tiers-restarted"));
    let (mut straight, mut restarted) = (one.open(), two.open());
    let buy = || [orders(vec![order(true, 10_000, 1_000)])];
    // The testnet selects fees when the minute of the day changes.
    let last = NOW + DAY + 120_000;
    let staker = signer(&signed(&buy()[0], last));
    for engine in [&mut straight, &mut restarted] {
        list_market(engine);
        let vip = |taker, maker, ntl_cutoff| VipRow {
            rates: [taker, maker, 0.0007, 0.0004],
            ntl_cutoff,
            staking_keep_frac_for_referrer: 1.0,
        };
        let tiers = FeeTiers::new(
            [0.0007, 0.0004],
            vec![vip(0.0004, 0.00008, 0), vip(0.0003, 0.00005, 20_009_999)],
            vec![MmRow { maker_fraction_cutoff: 1.5, add: -0.00002 }],
            vec![StakeRow { bps_of_max_supply_staked: 1.0, discount: 0.1 }],
        );
        let mut perps = engine.perps_mut();
        let trading = perps.trading.as_mut().unwrap();
        trading.fee_tiers = Some(tiers);
        trading.funding = Some(Funding::new(BucketGuard::new(0), 10_000_000, true, 0.0005));
        drop(perps);
        let token = engine.register_spot_token(SpotTokenSpec { name: "HYPE".into(), sz_decimals: 2, wei_decimals: 8 });
        engine.set_spot_token_max_supply(token, 1);
        let stake = UserDelegation { amount: 10_000_000_000_000, locked_until: JailingTime::EPOCH };
        engine.delegations_mut().user_delegations.insert(staker, [([1; 20], stake)].into());
    }
    // Each block buys 1,000 for 10 USD from the first account. The second one has
    // no volume of an earlier day, and then all users reach each row for makers.
    // In the last one the seller has 20.00 USD, which reaches the second row for
    // volume, and the buyer has a stake.
    let first = [orders(vec![order(false, 10_000, 3_000)]), buy()[0].clone()];
    // Taker and maker in units of 10^-6 USD.
    let blocks = [
        (NOW, &first[..], [5_000, 1_000]),
        (NOW + 60_000, &buy()[..], [4_000, -200]),
        (last, &buy()[..], [3_600, 500]),
    ];
    let mut seller = None;
    for (time, bodies, fees) in blocks {
        restarted.persist_checkpoint().unwrap();
        drop(restarted);
        restarted = two.open();
        let before = seller.map_or(10_000_000, |user| straight.perps().balances[&user]);
        let users = apply(&mut straight, time, bodies).unwrap();
        assert_eq!(users, apply(&mut restarted, time, bodies).unwrap());
        assert_eq!(restarted.abci_state_root(), straight.abci_state_root());
        assert_eq!(restarted.perps(), straight.perps());
        let seller = *seller.get_or_insert(users[0]);
        let balance = |user: &Address| restarted.perps().balances[user];
        // The buyer had 10 USD, which go to the seller.
        let paid = [-balance(users.last().unwrap()), before + 10_000_000 - balance(&seller)];
        assert_eq!(paid, fees, "{time}");
    }

    // userFees over HTTP after a restart (reader 0x297b000, RE-012-i11361-user-fees-state).
    // The seller made 20 USD on the first day and 10 on the second, all as a maker,
    // and now has the second row of the schedule.
    restarted.persist_checkpoint().unwrap();
    drop(restarted);
    let config = HttpServerConfig {
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(two.open())), config).unwrap();
    let ask = |user: &Address| {
        let user: String = user.iter().map(|byte| format!("{byte:02x}")).collect();
        let reply = http_post(server.local_addr(), "/info", &format!(r#"{{"type":"userFees","user":"0x{user}"}}"#));
        let reply = reply.unwrap();
        (reply.status_code, reply.body)
    };
    let row = |date: &str, cross: &str, add: &str, exchange: &str| {
        format!(r#"{{"date":"{date}","userCross":"{cross}","userAdd":"{add}","exchange":"{exchange}"}}"#)
    };
    let mut days: Vec<_> = (19..=31).map(|day| row(&format!("2024-12-{day}"), "0.0", "0.0", "0.0")).collect();
    days.push(row("2025-01-01", "0.0", "20.0", "20.0"));
    days.push(row("2025-01-02", "0.0", "10.0", "10.0"));
    let expected = [
        r#"{"dailyUserVlm":["#,
        &days.join(","),
        r#"],"feeSchedule":{"cross":"0.0005","add":"0.0001","spotCross":"0.0007","spotAdd":"0.0004","tiers":{"vip":["#,
        r#"{"ntlCutoff":"0.0","cross":"0.0004","add":"0.00008","spotCross":"0.0007","spotAdd":"0.0004"},"#,
        r#"{"ntlCutoff":"20.009999","cross":"0.0003","add":"0.00005","spotCross":"0.0007","spotAdd":"0.0004"}],"#,
        r#""mm":[{"makerFractionCutoff":"1.5","add":"-0.00002"}]},"referralDiscount":"0.0","#,
        r#""stakingDiscountTiers":[{"bpsOfMaxSupply":"0.0","discount":"0.0"},{"bpsOfMaxSupply":"1.0","discount":"0.1"}]},"#,
        r#""userCrossRate":"0.0003","userAddRate":"0.00005","userSpotCrossRate":"0.0007","userSpotAddRate":"0.0004","#,
        r#""activeReferralDiscount":"0.0","trial":null,"feeTrialEscrow":"0.0","nextTrialAvailableTimestamp":null,"#,
        r#""stakingLink":null,"activeStakingDiscount":{"bpsOfMaxSupply":"0.0","discount":"0.0"}}"#,
    ];
    assert_eq!(ask(&seller.unwrap()), (200, expected.concat()));
    // The buyer of the last block took 10 USD today and has a stake of 1 part in 10,000.
    let (status, body) = ask(&staker);
    assert_eq!(status, 200);
    assert!(body.contains(&row("2025-01-02", "10.0", "0.0", "10.0")), "{body}");
    assert!(body.ends_with(r#""activeStakingDiscount":{"bpsOfMaxSupply":"1.0","discount":"0.1"}}"#), "{body}");
}
