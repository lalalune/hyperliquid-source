//! The read precompiles on the states of `RE-011-i3918-node-state-reads/vectors.txt`, where the callbacks of #115 ran
//! on the same states in the interpreter of that packet.
//! `chains.txt` there has blocks of the EVM whose contracts call them, and `orders.txt` their replies after orders.

use std::collections::BTreeMap;

use clearinghouse::margin_table_registration::{RawMarginTable, RawMarginTier};
use clearinghouse::margin_user_state::MarginTier;
use dex_registry::registry::asset::AssetRecord;
use dex_registry::registry::oracle::OracleLane;
use exchange::perp_trade_limits::TradeTier;
use evm::{ReadPrecompileOutput, dispatch_read_precompile};
use node115_staking::JailingTime;
use node115_staking::delegation::UserDelegation;

use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use evm::system_transactions::{Erc20Transfer, NativeTransfer, SystemInputs, TransferData};
use evm::{EvmAccountRecord, U256, keccak256};
use node115_orderbook::matching::{Book, BookKind};
use node115_orderbook::trigger::{Tpsl, TriggerCondition};
use node115_orderbook::twap::ActiveTwap;
use node115_staking::withdrawal_queue::PendingWithdrawalSummary;

use super::read_precompiles::ReadPrecompiles;
use super::*;
use crate::block_actions::tests::{builder_fees, spot_orders};
use crate::leverage::Choice;
use crate::perp_deploy::{Deployment, margin_tables};
use crate::perp_ledger::PerpMarket;
use crate::trades::{Held, TradeTerms, Trading};

const CHAINS: &str = include_str!("../../../../research/work-items/RE-011-i3918-node-state-reads/chains.txt");
const ORDERS: &str = include_str!("../../../../research/work-items/RE-011-i3918-node-state-reads/orders.txt");
const VECTORS: &str = include_str!("../../../../research/work-items/RE-011-i3918-node-state-reads/vectors.txt");

pub(super) fn bytes(text: &str) -> Vec<u8> {
    let digits = text.trim_matches('-').as_bytes();
    digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect()
}

fn address(text: &str) -> [u8; 20] {
    bytes(text).try_into().unwrap()
}

fn number<T: std::str::FromStr<Err: std::fmt::Debug>>(text: &str) -> T {
    text.parse().unwrap()
}

fn market(name: &str) -> PerpMarket {
    PerpMarket { name: name.into(), sz_decimals: 5, margin_table: 20, oracle_px: 1, mark_px: 1 }
}

/// An engine whose data directory is gone, like that of the EVM block tests.
pub(super) fn engine(label: &str) -> NodeEngine {
    let dir = std::env::temp_dir().join(format!("hl-node-state-reads-{label}-{}", std::process::id()));
    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    engine
}

fn tiers(text: &str) -> impl Iterator<Item = (u64, u8, u64)> {
    text.split(',').filter(|tier| *tier != "-").map(|tier| {
        let [lower, leverage, deduction] = tier.split(':').collect::<Vec<_>>().try_into().unwrap();
        (number(lower), number(leverage), number(deduction))
    })
}

/// One line of a state. The DEX lines before it are `dexes`.
fn change(engine: &mut NodeEngine, dexes: usize, f: &[&str]) {
    let ledgers = &mut engine.ledgers;
    let created = |ledgers: &mut Ledgers| dexes > 1 && ledgers.deployment.is_some();
    match f[0] {
        "stake" => {
            let row = UserDelegation {
                amount: number(f[3]),
                locked_until: JailingTime::new(number(f[4]), number(f[5]), number(f[6])),
            };
            ledgers.delegations.user_delegations.entry(address(f[1])).or_default().insert(address(f[2]), row);
        }
        // A move of 0 cents leaves a row (`Coverage::has_row`).
        "user" => {
            ledgers.claims.values.insert(address(f[1]), 0);
        }
        "tokens" => {
            let token = SpotTokenSpec { name: "T".into(), sz_decimals: 0, wei_decimals: 8 };
            ledgers.spot.tokens = vec![token; number(f[1])];
        }
        "balance" => {
            let row = SpotBalance { total: number(f[3]), hold: number(f[4]), entry_ntl: number(f[5]) };
            ledgers.spot.user_states.entry(address(f[1])).or_default().insert(number(f[2]), row);
        }
        "free" => {
            ledgers.withdrawals.user_balances.insert(address(f[1]), number(f[2]));
        }
        "pending" => {
            let row = PendingWithdrawalSummary { pending_wei: number(f[2]), pending_count: number(f[3]) };
            ledgers.withdrawals.pending_by_user.insert(address(f[1]), row);
        }
        "dex" if dexes > 1 => {
            let deployment = ledgers.deployment.get_or_insert_with(|| Deployment::new(deployment_tests::inputs(), None));
            deployment.add_for_test(&format!("dex{dexes}"));
        }
        "dex" => {}
        "asset" => {
            let (name, margin_table, decimals) = (bytes(f[1]), number(f[2]), number(f[4]));
            let (oracle_px, mark_px) = (number(f[5]), number(f[6]));
            if !created(ledgers) {
                assert_eq!(f[3], "0", "a market of the first DEX has no margin mode here");
                let name = String::from_utf8(name).unwrap();
                ledgers.perps.markets.push(PerpMarket { name, sz_decimals: decimals, margin_table, oracle_px, mark_px });
                return;
            }
            let house = &mut ledgers.deployment.as_mut().unwrap().row_for_test(&format!("dex{dexes}")).clearinghouse.house;
            let record = AssetRecord { name, decimals, key: margin_table, flag: number(f[3]) };
            house.metadata.assets.records.push(record);
            let lane = |price| OracleLane { values: [price, 11], stamp: [0; 12] };
            house.oracle.push([lane(oracle_px), lane(mark_px), lane(31)]);
        }
        "table" => {
            let id = number(f[1]);
            if !created(ledgers) {
                let tier = |(lower_bound, max_leverage, maintenance_deduction)| TradeTier {
                    margin: MarginTier { lower_bound, max_leverage, maintenance_deduction },
                    cap: None,
                };
                ledgers.perps.margin_tables.insert(id, tiers(f[2]).map(tier).collect());
                return;
            }
            let house = &mut ledgers.deployment.as_mut().unwrap().row_for_test(&format!("dex{dexes}")).clearinghouse.house;
            // A DEX starts with table 50, and each new one gets the next number.
            if id != 50 {
                let tier = |(lower_bound, leverage, _): (u64, u8, u64)| RawMarginTier {
                    lower_bound,
                    max_leverage: leverage.try_into().unwrap(),
                };
                let table = RawMarginTable { description: String::new(), margin_tiers: tiers(f[2]).map(tier).collect() };
                margin_tables::insert(&mut house.metadata.tables, table, 0).unwrap();
            }
            assert_eq!(margin_tables::rows(&house.metadata.tables).last().unwrap().0, id);
        }
        "account" => {
            ledgers.perps.balances.insert(address(f[1]), number(f[2]));
        }
        "position" => {
            let (user, asset): (_, u32) = (address(f[1]), number(f[2]));
            let choice = Choice { is_cross: f[3] == "0", leverage: number(f[4]), margin_table: number(f[11]) };
            ledgers.perps.leverages.insert((user, asset.into()), choice);
            let held = Held {
                size: number(f[6]),
                isolated_balance: number(f[5]),
                funding: [number(f[7]), number(f[8]), number(f[9])],
                entry_value: number(f[10]),
            };
            // A leverage that was only chosen has no row in the state of trades.
            if [held.size, held.isolated_balance, held.entry_value as i64] != [0; 3] {
                ledgers.perps.trading.get_or_insert_with(trading).hold(user, asset, held);
            }
        }
        other => panic!("{other}"),
    }
}

fn trading() -> Trading {
    let terms = TradeTerms {
        fee_rates: [0.0; 2],
        quote_price: 1.0,
        fee_shares: vec![],
        fee_remainder: [9; 20],
        max_withdraw_leverage: 5,
    };
    Trading::new(terms, BucketGuard::new(0), BucketGuard::new(0))
}

/// The reply in the form of the vectors.
fn reply(output: ReadPrecompileOutput) -> String {
    match output {
        ReadPrecompileOutput::Ok { gas_used, bytes } => {
            format!("ok {gas_used} {}", bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
        }
        ReadPrecompileOutput::OutOfGas => "gas".into(),
        ReadPrecompileOutput::Error(text) => format!("error {}", text.replace(' ', "_")),
        ReadPrecompileOutput::UnexpectedError(text) => panic!("{text}"),
    }
}

#[test]
fn reads_give_what_115_gives_on_the_same_states() {
    let (mut node, mut name, mut dexes) = (None, "", 0);
    let mut compared = BTreeMap::new();
    for line in VECTORS.lines() {
        let f: Vec<_> = line.split(' ').collect();
        match f[0] {
            "state" => {
                (name, dexes) = (f[1], 0);
                node = Some(engine(name));
            }
            "call" => {
                let node = node.as_mut().unwrap();
                // Without a market this engine does not say that a user is unknown.
                if node.ledgers.perps.markets.is_empty() {
                    node.ledgers.perps.markets.push(market("BTC"));
                }
                let reads = ReadPrecompiles::new(node);
                let suffix = u16::from_str_radix(f[1], 16).unwrap();
                let got = reply(dispatch_read_precompile(suffix, &bytes(f[2]), number(f[3]), &reads));
                // Where #115 panics there is no answer.
                assert_eq!(reads.missing(), f[4] == "stop", "{name}: {line}");
                assert!(reads.missing() || got == f[4..].join(" "), "{name}: {line}: {got}");
                *compared.entry(suffix).or_insert(0) += 1;
            }
            _ => {
                dexes += usize::from(f[0] == "dex");
                change(node.as_mut().unwrap(), dexes, &f);
            }
        }
    }
    assert_eq!(compared, COMPARED.into());
}

/// Calls by precompile.
const COMPARED: [(u16, usize); 9] = [
    (0x0800, 208),
    (0x0803, 11),
    (0x0804, 40),
    (0x0806, 68),
    (0x0807, 48),
    (0x080a, 68),
    (0x080f, 124),
    (0x0810, 34),
    (0x0813, 303),
];

/// Which addresses have a row in the table of users, and which this node cannot tell.
#[test]
fn an_address_without_a_known_row_is_not_answered() {
    let ask = |node: &NodeEngine, user: [u8; 20]| {
        let reads = ReadPrecompiles::new(node);
        let input = [&[0; 12][..], &user].concat();
        let got = dispatch_read_precompile(0x0810, &input, 1_000_000, &reads);
        match got {
            ReadPrecompileOutput::Ok { bytes, .. } => Some(bytes[31]),
            _ => {
                assert!(reads.missing(), "{got:?}");
                None
            }
        }
    };
    let mut node = engine("rows");
    let [user, child, vault, agent, staker, unpaid, on_evm, spot_trader, new_child] = std::array::from_fn(|n| [n as u8 + 1; 20]);
    let [trader, holder, day_trader, resting, resting_spot, trigger, twap] = std::array::from_fn(|n| [n as u8 + 0x41; 20]);
    // Without a market the state is not taken as complete.
    assert_eq!(ask(&node, user), None);
    node.ledgers.perps.markets.push(market("BTC"));
    assert_eq!(ask(&node, user), Some(0));

    node.ledgers.sub_accounts = with_child(child);
    node.ledgers.vaults.insert(vault, [0x98; 20], "vault", false);
    node.ledgers.agents.0.agents.linked.agent_to_user.push((agent, [0x97; 20]));
    node.ledgers.withdrawals.user_balances.insert(staker, 5);
    node.ledgers.l1_validators.unpaid.insert(unpaid);
    node.ledgers.evm.set_account(on_evm, Default::default());
    // Trades and orders that were given to the node, without an account.
    node.ledgers.spot_trades.volumes.insert(spot_trader, (7, 8));
    node.ledgers.spot_trades.days.insert((day_trader, 3), (7, 8));
    let trades = node.ledgers.perps.trading.insert(trading());
    trades.traded(trader, (7, 8));
    trades.hold(holder, 0, Held::default());
    for (asset, kind, user) in [(0, BookKind::Perp, resting), (10_000, BookKind::Spot, resting_spot)] {
        let book = Book::from_open_orders(kind, Some(Px(37)), [bid(user)], &mut NoopOverflowSink).unwrap();
        *node.ledgers.books.entry_or_default(asset) = book;
    }
    let condition = TriggerCondition { is_market: true, trigger_px: Px(21), tpsl: Tpsl::Sl };
    node.ledgers.triggers.insert(TriggerOrder {
        oid: 6,
        user: trigger,
        side: Side::Ask,
        limit_px: Px(19),
        sz: Sz(20),
        reduce_only: true,
        is_position_tpsl: false,
        trigger: condition,
        timestamp: 22,
        cloid: None,
        peer_oid: None,
    });
    let row = ActiveTwap { twap_id: 7, user: twap, side: Side::Bid, reduce_only: false, randomize: false, tick: 1 };
    node.ledgers.twaps.meta.insert((twap, 7), row);
    // 0x285d0bd adds a row for a new sub-account, which only an older file does not have. The rest may have
    // one that was not recorded.
    node.ledgers.replay.ensure_ust_row(new_child);
    let known = [(user, Some(0)), (child, Some(1)), (new_child, Some(1)), (unpaid, Some(1))];
    let unknown = [
        vault, agent, staker, on_evm, spot_trader, day_trader, trader, holder, resting, resting_spot, trigger, twap,
    ];
    for (who, want) in known.into_iter().chain(unknown.map(|who| (who, None))) {
        assert_eq!(ask(&node, who), want, "{}", who[0]);
    }
    // `userRole` looks at vaults and agents before the table.
    assert!(unknown[2..].iter().all(|who| node.user_role(who).is_none()));
    for who in unknown {
        node.ledgers.claims.values.insert(who, 0);
        assert_eq!(ask(&node, who), Some(1), "{}", who[0]);
    }
    // Some moves of an older ledger file were not recorded.
    node.ledgers.coverage.rows = false;
    assert_eq!([user, child, new_child, vault].map(|who| ask(&node, who)), [None, Some(1), Some(1), Some(1)]);
}

/// A resting order of `user`.
fn bid(user: [u8; 20]) -> OrderRecord {
    OrderRecord {
        oid: 5,
        user,
        side: Side::Bid,
        limit_px: Px(31),
        sz: Sz(24),
        orig_sz: Sz(25),
        reduce_only: false,
        timestamp: 26,
        tif: None,
        cloid: None,
        prev: None,
        next: None,
        peer_oid: None,
        parent_oid: None,
        child_oids: vec![],
        builder: None,
    }
}

/// #115 panics for a margin table that a DEX does not have. A position without a leverage is no state of it.
#[test]
fn an_impossible_perp_state_is_not_answered() {
    let mut node = engine("impossible");
    node.ledgers.perps.markets = [("A", 60), ("B", 5)].map(|(name, margin_table)| PerpMarket { margin_table, ..market(name) }).into();
    node.ledgers.perps.trading.get_or_insert_with(trading).hold([0; 20], 1, Held { size: 1, ..Held::default() });
    let ask = |suffix, last: u8| {
        let mut input = [0; 64];
        input[if suffix == 0x080a { 31 } else { 63 }] = last;
        let reads = ReadPrecompiles::new(&node);
        let got = dispatch_read_precompile(suffix, &input, 1_000_000, &reads);
        (matches!(got, ReadPrecompileOutput::Ok { .. }), reads.missing())
    };
    assert_eq!([ask(0x080a, 0), ask(0x0800, 0), ask(0x0813, 1)], [(false, true); 3]);
    // The last word of the input is no DEX, but the user 1, who has no position.
    assert_eq!([ask(0x080a, 1), ask(0x080f, 1)], [(true, false); 2]);
    // The user 0 has one without a leverage.
    assert_eq!(ask(0x080f, 0), (false, true));
}

/// Orders and cancels in blocks of this node, and what 0x0801, or 0x0800, 0x0803, 0x080f and 0x0813, give for each user
/// after each of them. In `orders.txt` the callbacks ran on the exchange that the actions of #115 had left: with the holds
/// of resting spot orders, and with positions, margins and fees of builders.
#[test]
fn reads_find_what_orders_have_left() {
    let mut node = engine("orders");
    let mut compared = BTreeMap::new();
    for scenario in ORDERS.split("scenario ").skip(1) {
        let mut ops = scenario.split("\n> ");
        let [kind, name, users, amount] = ops.next().unwrap().split(' ').collect::<Vec<_>>().try_into().unwrap();
        let spot = kind == "spot";
        let ledgers = if spot { spot_orders::opened(users, number(amount)) } else { builder_fees::opened(users, number(amount)) };
        let mut run = spot_orders::Run { chain: ChainName::Mainnet, height: 1, ledgers };
        let mut replies = BTreeMap::new();
        for (time, op) in (spot_orders::NOW..).zip(ops) {
            let mut lines = op.lines();
            let op = lines.next().unwrap();
            let _ = if spot { run.reply(time, op) } else { builder_fees::reply(run.chain, &mut run.ledgers, time, op) };
            for line in lines {
                let [suffix, user, n, reply] = line.splitn(4, ' ').collect::<Vec<_>>().try_into().unwrap();
                replies.insert((suffix, user, n), reply);
            }
            std::mem::swap(&mut node.ledgers, &mut run.ledgers);
            for (&(suffix, user, n), &want) in &replies {
                let (who, n) = ([&[0; 12][..], &spot_orders::user(user)].concat(), wide(&format!("{:x}", number::<u64>(n))));
                let input = match suffix {
                    "0803" => who,
                    "080f" => [&n[..], &who].concat(),
                    _ => [&who[..], &n].concat(),
                };
                let reads = ReadPrecompiles::new(&node);
                let got = dispatch_read_precompile(u16::from_str_radix(suffix, 16).unwrap(), &input, 1_000_000, &reads);
                assert_eq!(reply(got), want, "{kind} {name}: {op}: {suffix} {user}");
                assert!(!reads.missing());
                *compared.entry(suffix).or_insert(0) += 1;
            }
            std::mem::swap(&mut node.ledgers, &mut run.ledgers);
        }
    }
    assert_eq!(compared, [("0800", 525), ("0801", 1188), ("0803", 525), ("080f", 525), ("0813", 525)].into());
}

/// The balances, stakes and prices of a state file are not in the ledgers. Its users are.
#[test]
fn a_start_from_a_state_file_answers_the_height_and_its_users() {
    let bytes = include_bytes!("../../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp");
    let state = node115_abci::state::named_checkpoint_typed::decode_named_checkpoint(bytes).unwrap();
    let mut node = engine("started");
    node.ledgers = crate::state_start::ledgers(&state, [42; 32]).unwrap();
    // It has the accounts without any amount, which no read may take for an empty account.
    let Ledgers { perps, spot, delegations, .. } = &node.ledgers;
    assert!(!perps.balances.is_empty() && perps.balances.values().all(|cash| *cash == 0) && perps.markets.is_empty());
    assert!(!spot.user_states.is_empty() && spot.user_states.values().all(BTreeMap::is_empty) && spot.tokens.is_empty());
    assert!(perps.trading.is_none() && delegations.user_delegations.is_empty());
    let ask = |node: &NodeEngine, suffix, input: &[u8]| {
        let reads = ReadPrecompiles::new(node);
        let got = dispatch_read_precompile(suffix, input, 1_000_000, &reads);
        (matches!(got, ReadPrecompileOutput::Ok { .. }), reads.missing())
    };
    for suffix in evm::READ_PRECOMPILE_SUFFIXES {
        assert_eq!(ask(&node, suffix, &[0; 64]), (suffix == 0x0809, suffix != 0x0809), "{suffix:#x}");
    }
    // Nothing says that #115 has a row for a sub-account of the file.
    let child = [0x5a; 20];
    node.ledgers.sub_accounts = with_child(child);
    let user = *node.ledgers.replay.usage.keys().next().unwrap();
    for (who, answered) in [(user, true), (child, false)] {
        assert_eq!(ask(&node, 0x0810, &[&[0; 12][..], &who].concat()), (answered, !answered));
    }
}

fn with_child(child: [u8; 20]) -> crate::sub_accounts::SubAccounts {
    let mut rows = Vec::new();
    crate::ledgers::put(&mut rows, vec![([0x99u8; 20], vec![(child, ("child".to_string(), 150u64))])]);
    crate::sub_accounts::SubAccounts::decode(&mut rows.as_slice()).unwrap()
}

fn wide(text: &str) -> [u8; 32] {
    bytes(&format!("{text:0>64}")).try_into().unwrap()
}

/// A queued transfer with data, whose gas limit is that of the row.
fn transfer(f: &[&str]) -> Erc20Transfer {
    Erc20Transfer {
        wei: U256::from_be_bytes(wide(f[1])),
        token: number(f[2]),
        system_address: address(f[3]),
        contract: address(f[4]),
        user: address(f[5]),
        data: Some(TransferData {
            recipient: wide(f[6]),
            gas_limit: number(f[7]),
            nonce: number(f[8]),
            chain: number(f[9]),
            data: bytes(f[10]),
        }),
    }
}

/// The next L1 block without actions, at a time in seconds. Its end builds the block of one lane, or none.
fn l1_block(node: &mut NodeEngine, seconds: u64, big: Option<bool>, erc20: Vec<Erc20Transfer>) -> Result<(), EngineError> {
    let guard = |lane| BucketGuard { bucket_millis: 1_000, last_bucket: seconds - u64::from(big == Some(lane)) };
    let (small_guard, big_guard) = (guard(false), guard(true));
    node.set_l1_to_evm(Some(L1ToEvm { enabled: true, erc20, small_guard, big_guard, ..Default::default() }));
    let height = node.latest_height() + 1;
    let tx_payload = block_actions::encode_payload(seconds * 1_000, &[]).unwrap();
    node.apply_block(NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] }).map(drop)
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The end of the L1 block builds each block from the queued rows, and the contract finds what it finds in #115:
/// replies, gas, warm addresses and, for `0x0809`, the height of that L1 block.
#[test]
fn contracts_in_a_block_read_the_state_of_the_l1() {
    let (mut node, mut name, mut dexes, mut height) = (engine("chains"), "", 0, 0);
    let (mut queue, mut systems, mut slots) = (Vec::new(), Vec::new().into_iter(), BTreeMap::new());
    let mut compared = [0; 4];
    let stored = |node: &NodeEngine| -> BTreeMap<_, _> {
        node.evm_state().storage().filter(|(_, value)| **value != [0; 32]).map(|(key, value)| (*key, *value)).collect()
    };
    for line in CHAINS.lines() {
        let f: Vec<_> = line.split(' ').collect();
        match f[0] {
            "chain" => {
                assert_eq!(stored(&node), slots, "{name}");
                (name, dexes, height) = (f[1], 0, 0);
                slots.clear();
                // The chain ID of the target's blocks is 999.
                node = engine(name);
                node.chain = ChainName::Mainnet;
                node.install_evm_system_contracts();
                compared[0] += 1;
            }
            "core" => {
                dexes += usize::from(f[1] == "dex");
                change(&mut node, dexes, &f[1..]);
            }
            "a" => {
                let who = address(f[1]);
                let mut state = node.evm_state_mut();
                // The code of a system contract is not in the chains.
                let code_hash = if f[4] == "system" {
                    state.account(&who).unwrap().code_hash
                } else {
                    let code = bytes(f[4]);
                    state.insert_code(keccak256(&code), code.clone());
                    keccak256(&code)
                };
                state.set_account(who, EvmAccountRecord { nonce: number(f[2]), balance: number(f[3]), code_hash });
            }
            "erc20" => queue.push(transfer(&f)),
            "height" => height = number(f[1]),
            "block" => {
                let seconds = number(f[2]);
                while node.latest_height() + 1 < height {
                    l1_block(&mut node, seconds - 1, None, Vec::new()).unwrap();
                }
                if node.evm_head() == 0 {
                    // The parent is the empty header that the target's state begins with.
                    node.evm_state_mut().record_block_hash(0, wide(f[6]));
                }
                l1_block(&mut node, seconds, Some(f[1] == "1"), std::mem::take(&mut queue)).unwrap();
                assert_eq!(node.latest_height(), height, "{name}");
                let block = node.evm_block_at(node.evm_head()).unwrap();
                let got = format!(
                    "{} {} {} {} {} {}",
                    f[2], block.number, block.base_fee_per_gas, block.gas_used, hex(&block.parent_hash), hex(&block.hash)
                );
                assert_eq!(got, f[2..].join(" "), "{name}");
                systems = block.system_transactions.clone().into_iter();
                compared[1] += 1;
            }
            // Success and gas are not stored. The contract stores what depends on them.
            "system" => {
                let tx = systems.next().unwrap();
                let got = [hex(&tx.from), hex(&tx.to.unwrap()), tx.nonce.to_string(), tx.gas.to_string()];
                assert_eq!((&got[..], hex(&tx.input)), (&f[1..5].iter().map(|x| x.to_string()).collect::<Vec<_>>()[..], f[6].into()));
                assert_eq!(f[7], "1", "{name}");
                compared[2] += 1;
            }
            "S" => {
                let (key, value) = ((address(f[1]), wide(f[2])), wide(f[3]));
                if height == 0 {
                    node.evm_state_mut().sstore(key.0, key.1, value);
                } else {
                    assert_eq!(hex(&node.evm_state().storage_peek(&key.0, &key.1)), hex(&value), "{name}: {line}");
                    compared[3] += 1;
                }
                if value == [0; 32] { slots.remove(&key) } else { slots.insert(key, value) };
            }
            "A" => {
                let account = node.evm_state().account(&address(f[1])).unwrap();
                assert_eq!((account.nonce, account.balance), (number(f[2]), number(f[3])), "{name}: {line}");
            }
            "count" => {}
            other => panic!("{other}"),
        }
    }
    assert_eq!(stored(&node), slots, "{name}");
    // Chains, blocks, system transactions, and slots after a block.
    assert_eq!(compared, [6, 8, 8, 151]);
}

/// #115 has the state for every read. This node refuses the L1 block instead of going on with a wrong one.
#[test]
fn a_block_with_a_read_without_an_answer_is_refused() {
    const CONTRACT: [u8; 20] = [0xc2; 20];
    let mut node = engine("unanswered");
    node.install_evm_system_contracts();
    node.ledgers.perps.markets.push(market("BTC"));
    let on_evm = [0x31; 20];
    node.evm_state_mut().set_account(on_evm, EvmAccountRecord { nonce: 1, ..Default::default() });
    // STATICCALL with the address as its one word. `end` is the code behind it.
    let asks = |suffix: u16, who: &[u8; 20], end: &str| {
        bytes(&format!("73{}5f525f5f60205f61{suffix:04x}5afa{end}", hex(who)))
    };
    let row = transfer(&["", "1", "5", &"05".repeat(20), &hex(&CONTRACT), &"06".repeat(20), "0", "100000", "0", "0", "-"]);
    let mut seconds = 1_775_000_000;
    let mut run = |node: &mut NodeEngine, code: Vec<u8>| {
        seconds += 1;
        node.evm_state_mut().set_contract(CONTRACT, keccak256(&code), code);
        let before = (node.evm_state().clone(), node.evm_head(), node.latest_height());
        let result = l1_block(node, seconds, Some(false), vec![row.clone()]).map_err(|error| error.to_string());
        let after = (node.evm_state().clone(), node.evm_head(), node.latest_height());
        assert_eq!(result.is_err(), before == after);
        result.err()
    };
    let refused = "block refused: a block of the EVM uses a read precompile without an answer here";
    // A token record, also if the transaction is undone, and a user that only the EVM knows.
    for code in [asks(0x080c, &[0; 20], "00"), asks(0x080c, &[0; 20], "5f5ffd"), asks(0x0810, &on_evm, "00")] {
        assert_eq!(run(&mut node, code).as_deref(), Some(refused));
    }
    // The input is wrong before any state is looked at, and nobody knows the last user.
    for code in [asks(0x080c, &[1; 20], "00"), asks(0x0810, &[0x32; 20], "00")] {
        assert_eq!(run(&mut node, code), None);
    }
    // 0x0801 of the user 0 and token 0, with success and the size of the reply in the slots 0 and 1. A new node has no
    // tokens.
    let balance = bytes("60605f60405f6108015afa5f553d60015500");
    assert_eq!(run(&mut node, balance.clone()).as_deref(), Some(refused));
    node.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
    assert_eq!(run(&mut node, balance), None);
    let slot = |n: u8| node.evm_state().storage_peek(&CONTRACT, &wide(&format!("{n:x}")))[31];
    assert_eq!([slot(0), slot(1)], [1, 0x60]);
}

/// A new node has no tokens and no markets. It does not say that one does not exist before it has any.
#[test]
fn an_empty_list_is_not_answered() {
    let mut node = engine("lists");
    let ask = |node: &NodeEngine, suffix, asset: u8| {
        let mut input = [0; 64];
        input[if suffix == 0x0806 { 31 } else { 63 }] = asset;
        let reads = ReadPrecompiles::new(node);
        let got = dispatch_read_precompile(suffix, &input[..if suffix == 0x0806 { 32 } else { 64 }], 1_000_000, &reads);
        if reads.missing() { "missing".into() } else { reply(got) }
    };
    for (suffix, asset) in [(0x0801, 0), (0x0801, 9), (0x0806, 0), (0x0800, 9)] {
        assert_eq!(ask(&node, suffix, asset), "missing", "{suffix:#x} {asset}");
    }
    node.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
    node.ledgers.perps.markets.push(market("BTC"));
    assert!(ask(&node, 0x0801, 0).starts_with("ok "));
    assert_eq!(ask(&node, 0x0801, 9), "error Invalid_token");
    assert_eq!(ask(&node, 0x0800, 9), "error Asset_9_is_out_of_range.");
}

/// The node is without the state of the EVM while the builder runs. After an error it has it again.
#[test]
fn a_failed_build_gives_the_state_of_the_evm_back() {
    let mut node = engine("failed-build");
    node.install_evm_system_contracts();
    // The balance has no room for the transfer.
    let full = [7; 20];
    node.evm_state_mut().set_account(full, EvmAccountRecord { nonce: 3, balance: u128::MAX, ..Default::default() });
    let supply = node.evm_state().account(&[0x22; 20]).cloned().unwrap_or_default();
    node.evm_state_mut().set_account([0x22; 20], EvmAccountRecord { balance: 1_000, ..supply });
    let before = (node.evm_state().clone(), node.evm_head());
    let system = SystemInputs { native: vec![NativeTransfer { wei: U256::from_u64(3), user: full }], ..Default::default() };
    for kind in [EvmBlockKind::Small, EvmBlockKind::Big] {
        let (cfg, pools, sink) = (evm::ExecutorConfig::default(), &mut Default::default(), &mut Vec::new());
        let built = node.build_evm_block_from_pools(kind, 1_775_000_000, cfg, &system, pools, None, &|_, _| false, sink);
        assert!(format!("{:?}", built.err().unwrap()).contains("BalanceOverflow"));
        assert!(before == (node.evm_state().clone(), node.evm_head()), "{kind:?}");
    }
}
