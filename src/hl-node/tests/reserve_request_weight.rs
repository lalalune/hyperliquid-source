//! `reserveRequestWeight` in signed blocks, with restarts between them, and the
//! `userRateLimit` reply that reports the weight
//! (`RE-010-i3924-reserve-request-weight-blocks`). The keys are synthetic.

use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use action_wire::eip712::ChainSelector;
use action_wire::user::{ContainerMode, DataMode, L1Action, NamedAction, SignedAction, UserAction, UserSignedAction};
use action_wire::{ActionContext, Address};
use clearinghouse::margin_user_state::MarginTier;
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::perp_ledger::PerpMarket;
use hl_node::send_signed::sign_hash;
use hl_node::trades::{TradeTerms, Trading};
use hl_node::wallet::secret_key_to_address;
use node115_abci::state::state_ust::Ust;
use node115_base::bucket_guard::BucketGuard;
use node115_fees::tiers::{BaseFeeRates, FeeSchedule, VipFeeTier};

const NOW: u64 = 1_735_689_600_000;
/// Gets an eighth of each fee, and [`REST`] what is left.
const SHARE: Address = [8; 20];
const REST: Address = [9; 20];
const APPLIED: ActionResult = ActionResult::Applied;

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-reserve-{label}-{}", std::process::id()));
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

struct Key([u8; 32]);

impl Key {
    fn address(&self) -> Address {
        secret_key_to_address(&self.0).unwrap()
    }

    fn sign<'a>(&self, action: &'a [u8], nonce: u64, vault_address: Option<Address>) -> SignedAction<'a> {
        let context = ActionContext { chain: ChainSelector::Testnet, nonce, vault_address, expires_after: None };
        let digest = NamedAction::parse(action).unwrap().signing_digest(&context, None).unwrap();
        let signature = sign_hash(&self.0, &digest).node_record();
        SignedAction { signature, vault_address, action, is_frontend: false, nonce, expires_after: None }
    }
}

/// One market, the terms of trades, and these perpetual balances.
fn list_market(engine: &mut NodeEngine, balances: &[(Address, i64)]) {
    engine.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 2, wei_decimals: 8 });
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
    let terms = TradeTerms {
        fee_rates: [0.0005, 0.0001],
        quote_price: 1.0,
        fee_shares: vec![(SHARE, 0.125)],
        fee_remainder: REST,
        max_withdraw_leverage: 10,
    };
    perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(3_600_000)));
    perps.balances = balances.iter().copied().collect();
}

fn run(engine: &mut NodeEngine, time: u64, actions: &[SignedAction<'_>]) -> Result<Vec<ActionResult>, String> {
    let height = engine.latest_height() + 1;
    let tx_payload = encode_payload(time, actions).unwrap();
    let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
    engine.apply_block(block).map_err(|error| error.to_string())?;
    Ok(engine.last_action_results().to_vec())
}

/// Rows with nothing in them. #115 admits an action only of a user with a row.
fn load_rows(engine: &mut NodeEngine, users: &[Address]) {
    let mut bytes = vec![0x90 | users.len() as u8];
    for user in users {
        bytes.extend(b"\x92\xc4\x14");
        bytes.extend(user);
        bytes.push(0x80);
    }
    engine.load_locus_ust(&Ust::decode(&bytes).unwrap().0);
}

/// With the chain ID of the test network.
fn typed(action: UserAction<'_>) -> Vec<u8> {
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    let action = UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action };
    action.encode(ContainerMode::Map, DataMode::Binary).unwrap()
}

fn buy(weight: u64, destination: Option<Address>) -> Vec<u8> {
    L1Action::ReserveRequestWeight { weight, destination }.encode(ContainerMode::Map).unwrap()
}

/// `nRequestsUsed` and `nRequestsSurplus` of each user, over HTTP. None of them has traded.
fn limits(engine: NodeEngine, users: &[Address]) -> Vec<(u64, u64)> {
    let word = |reply: &str, name: &str| serde_json::from_str::<serde_json::Value>(reply).unwrap()[name].as_u64().unwrap();
    let split = |reply: String| {
        let (used, surplus) = (word(&reply, "nRequestsUsed"), word(&reply, "nRequestsSurplus"));
        let expected = format!(r#"{{"cumVlm":"0.0","nRequestsUsed":{used},"nRequestsCap":10000,"nRequestsSurplus":{surplus}}}"#);
        assert_eq!(reply, expected);
        (used, surplus)
    };
    replies(engine, users).into_iter().map(split).collect()
}

fn replies(engine: NodeEngine, users: &[Address]) -> Vec<String> {
    let config = HttpServerConfig { bind_addr: ([127, 0, 0, 1], 0).into(), serve_info: true, serve_evm_rpc: false };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    let ask = |user: &Address| {
        let body = format!(r#"{{"type":"userRateLimit","user":"{}"}}"#, format_hex_20(user));
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(reply.status_code, 200, "{}", reply.body);
        reply.body
    };
    let replies = users.iter().map(ask).collect();
    server.stop();
    replies
}

/// The same blocks in a node that stops after each one and in a node that does not.
#[test]
fn a_user_pays_for_the_weight_of_another_with_restarts_between_blocks() {
    let (payer, friend) = (Key([1; 32]), Key([2; 32]));
    let for_friend = buy(100, Some(friend.address()));
    let (own, too_much) = (buy(3, None), buy(1_898, None));
    let limit = buy(0x0ccc_cccc_cccc_cccc, None);
    let to = format_hex_20(&friend.address());
    let gift = typed(UserAction::UsdSend { destination: &to, amount: "1.5", time: NOW + 1 });
    let rejected = ActionResult::Rejected;
    let blocks = [
        // No row for the friend yet. It gets one with its first money, of which 1 USD is the fee.
        (
            vec![
                payer.sign(&for_friend, NOW, None),
                payer.sign(&gift, NOW + 1, None),
                payer.sign(&for_friend, NOW + 2, None),
            ],
            vec![rejected(0x36), APPLIED, APPLIED],
        ),
        // 948,500 are left after the first of these, for 1,897 requests. No account can be named.
        (
            vec![
                payer.sign(&own, NOW + 3, None),
                payer.sign(&too_much, NOW + 4, None),
                payer.sign(&limit, NOW + 5, None),
                payer.sign(&own, NOW + 6, Some(friend.address())),
                payer.sign(&own, NOW + 3, None),
            ],
            vec![APPLIED, rejected(0x35), rejected(0x154), rejected(0x15), rejected(0xcd)],
        ),
        (vec![payer.sign(&for_friend, NOW + 7, None)], vec![APPLIED]),
    ];
    let (one, two) = (Dir::new("straight"), Dir::new("restarted"));
    let (mut straight, mut stopped) = (one.open(), two.open());
    for engine in [&mut straight, &mut stopped] {
        list_market(engine, &[(payer.address(), 2_500_000)]);
        load_rows(engine, &[payer.address()]);
    }
    let mut balances = Vec::new();
    for (index, (actions, expected)) in (0..).zip(&blocks) {
        for engine in [&mut straight, &mut stopped] {
            assert_eq!(run(engine, NOW + 10 * index, actions).unwrap(), *expected);
        }
        stopped.persist_checkpoint().unwrap();
        drop(stopped);
        stopped = two.open();
        assert_eq!(stopped.abci_state_root(), straight.abci_state_root());
        assert_eq!(stopped.perps(), straight.perps());
        let of = |user: &Address| stopped.perps().balances[user];
        balances.push([payer.address(), SHARE, REST].map(|user| of(&user)));
        assert_eq!(of(&friend.address()), 500_000);
    }
    // 500 each, of which an eighth goes to one account and the rest to the other, as from the fee of 1 USD.
    let expected = [[950_000, 131_250, 918_750], [948_500, 131_437, 920_063], [898_500, 137_687, 963_813]];
    assert_eq!(balances, expected);
    assert_eq!(stopped.perps().trading.as_ref().unwrap().fee_value(), 1_101_500);
    // Seven admitted actions of the payer, as the named account and the used nonce do not count, and 3 bought.
    let users = [payer.address(), friend.address(), REST];
    let expected = [(4, 0), (0, 200), (0, 0)];
    assert_eq!(limits(stopped, &users), expected);
    assert_eq!(limits(straight, &users), expected);
}

/// Class 2: an agent is not looked up, so its key buys as an account of its own.
#[test]
fn an_agent_pays_from_its_own_balance() {
    let (owner, agent) = (Key([3; 32]), Key([4; 32]));
    let dir = Dir::new("agent");
    let mut engine = dir.open();
    list_market(&mut engine, &[(owner.address(), 1_000_000)]);
    load_rows(&mut engine, &[owner.address(), agent.address()]);
    engine.begin_block_guard_mut().bucket_millis = 1_000;
    let approve = typed(UserAction::ApproveAgent { agent_address: agent.address(), agent_name: None, nonce: NOW });
    assert_eq!(run(&mut engine, NOW, &[owner.sign(&approve, NOW, None)]).unwrap(), [APPLIED]);
    assert_eq!(engine.agent_owner(&agent.address()), Some(owner.address()));
    let ten = buy(10, None);
    // The owner has the money, and the agent has none.
    let first = run(&mut engine, NOW + 1, &[agent.sign(&ten, NOW + 1, None)]).unwrap();
    assert_eq!(first, [ActionResult::Rejected(0x35)]);
    engine.perps_mut().balances.insert(agent.address(), 5_000);
    let second = run(&mut engine, NOW + 2, &[agent.sign(&ten, NOW + 2, None)]).unwrap();
    assert_eq!(second, [APPLIED]);
    let balances = &engine.perps().balances;
    assert_eq!([&owner, &agent].map(|key| balances[&key.address()]), [1_000_000, 0]);
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let users = [owner.address(), agent.address()];
    assert_eq!(limits(dir.open(), &users), [(1, 0), (0, 8)]);
}

/// Field `r` of a #115 state file is the bought weight, and more is added to it.
#[test]
fn the_weight_of_a_state_file_row_is_kept() {
    let (payer, other) = (Key([5; 32]), [6; 20]);
    // [[payer, {"R": 7, "r": 100}], [other, {"R": 9}]]
    let mut bytes = vec![0x92, 0x92, 0xc4, 20];
    bytes.extend(payer.address());
    bytes.extend(b"\x82\xa1R\x07\xa1r\x64\x92\xc4\x14");
    bytes.extend(other);
    bytes.extend(b"\x81\xa1R\x09");
    let ust = Ust::decode(&bytes).unwrap().0;
    assert_eq!(ust.rows.iter().map(|(_, row)| (row.upper_r, row.r)).collect::<Vec<_>>(), [(7, 100), (9, 0)]);
    let dir = Dir::new("rows");
    let mut engine = dir.open();
    list_market(&mut engine, &[(payer.address(), 1_000_000)]);
    engine.load_locus_ust(&ust);
    let five = buy(5, None);
    assert_eq!(run(&mut engine, NOW, &[payer.sign(&five, NOW, None)]).unwrap(), [APPLIED]);
    engine.persist_checkpoint().unwrap();
    drop(engine);
    assert_eq!(limits(dir.open(), &[payer.address(), other]), [(0, 97), (9, 0)]);
}

/// The charge reads the two routes of a fee schedule and no rate, tier or volume (`verify.py` lists all that it
/// reads). `0x2b91990` counts the volume of spot trades for the cap only.
#[test]
fn a_fee_schedule_and_spot_volume_do_not_change_the_price() {
    let payer = Key([8; 32]);
    let dir = Dir::new("schedule");
    let mut engine = dir.open();
    list_market(&mut engine, &[(payer.address(), 1_000_000)]);
    load_rows(&mut engine, &[payer.address()]);
    let schedule = FeeSchedule {
        rates: BaseFeeRates { perp_cross: 0.0005, perp_add: 0.0002, spot_cross: 0.0007, spot_add: 0.0003 },
        vip_tiers: vec![VipFeeTier {
            cross: 0.0004,
            add: 0.0001,
            spot_cross: 0.0006,
            spot_add: 0.0002,
            ntl_cutoff: 100,
            tail: 0.5,
        }],
        mm_tiers: vec![],
        referral_discount: 0.04,
        referrer_keep: 0.1,
        destination: [0xd; 20],
        extra_destination_fractions: vec![([0xe; 20], 0.25)],
        stake_discount_tiers: vec![],
        weigh_spot_volume_double: true,
    };
    engine.provision_fee_schedule(&schedule).unwrap();
    // 1,234.56 USD with the factor of the quote token, and 600 without it.
    engine.spot_trades_mut().volumes.insert(payer.address(), (123_456, 60_000));
    let hundred = buy(100, None);
    assert_eq!(run(&mut engine, NOW, &[payer.sign(&hundred, NOW, None)]).unwrap(), [APPLIED]);
    let balances = &engine.perps().balances;
    assert_eq!([payer.address(), [0xe; 20], [0xd; 20]].map(|user| balances[&user]), [950_000, 12_500, 37_500]);
    assert!([SHARE, REST].iter().all(|user| !balances.contains_key(user)));
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let expected = r#"{"cumVlm":"1234.56","nRequestsUsed":0,"nRequestsCap":11234,"nRequestsSurplus":99}"#;
    assert_eq!(replies(dir.open(), &[payer.address()]), [expected]);
}

#[test]
fn a_state_without_the_fee_routes_refuses_the_block() {
    let payer = Key([7; 32]);
    let dir = Dir::new("no-routes");
    let mut engine = dir.open();
    let one = buy(1, None);
    let refused = Err("block refused: action 0: reserveRequestWeight is not implemented".to_owned());
    assert_eq!(run(&mut engine, NOW, &[payer.sign(&one, NOW, None)]), refused);
    list_market(&mut engine, &[(payer.address(), 1_000_000)]);
    engine.perps_mut().trading = None;
    assert_eq!(run(&mut engine, NOW, &[payer.sign(&one, NOW, None)]), refused);
    assert_eq!(engine.latest_height(), 0);
}
