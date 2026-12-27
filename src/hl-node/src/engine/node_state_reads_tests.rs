//! The read precompiles on the states of `RE-011-i3918-node-state-reads/vectors.txt`, where the callbacks of #115 ran
//! on the same states in the interpreter of that packet.

use std::collections::BTreeMap;

use clearinghouse::margin_table_registration::{RawMarginTable, RawMarginTier};
use clearinghouse::margin_user_state::MarginTier;
use dex_registry::registry::asset::AssetRecord;
use dex_registry::registry::oracle::OracleLane;
use exchange::perp_trade_limits::TradeTier;
use evm::{ReadPrecompileOutput, dispatch_read_precompile};
use node115_staking::JailingTime;
use node115_staking::delegation::UserDelegation;

use super::read_precompiles::ReadPrecompiles;
use super::*;
use crate::leverage::Choice;
use crate::perp_deploy::{Deployment, margin_tables};
use crate::perp_ledger::PerpMarket;
use crate::trades::{Held, TradeTerms, Trading};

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
            if held.size != 0 || held.entry_value != 0 {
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
                assert_eq!(got, f[4..].join(" "), "{name}: {line}");
                assert!(!reads.missing(), "{name}: {line}");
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
const COMPARED: [(u16, usize); 8] = [
    (0x0800, 208),
    (0x0804, 40),
    (0x0806, 64),
    (0x0807, 48),
    (0x080a, 68),
    (0x080f, 112),
    (0x0810, 34),
    (0x0813, 292),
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
    let [user, child, vault, agent, staker, unpaid, on_evm] = std::array::from_fn(|n| [n as u8 + 1; 20]);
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
    // 0x285d0bd adds a row for a new sub-account. The rest may have one that was not recorded.
    let want = [(user, Some(0)), (child, Some(1)), (vault, None), (agent, None), (staker, None), (unpaid, Some(1)), (on_evm, None)];
    for (who, want) in want {
        assert_eq!(ask(&node, who), want, "{}", who[0]);
    }
    for who in [vault, agent, staker, on_evm] {
        node.ledgers.claims.values.insert(who, 0);
        assert_eq!(ask(&node, who), Some(1), "{}", who[0]);
    }
    // Some moves of an older ledger file were not recorded.
    node.ledgers.coverage.rows = false;
    assert_eq!([user, child, vault].map(|who| ask(&node, who)), [None, Some(1), Some(1)]);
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

/// The balances, stakes and prices of a state file are not in the ledgers. Its users are.
#[test]
fn a_start_from_a_state_file_answers_the_height_and_its_users() {
    let bytes = include_bytes!("../../../../research/work-items/RE-009-node115-abci-named-checkpoint/populated.rmp");
    let state = node115_abci::state::named_checkpoint_typed::decode_named_checkpoint(bytes).unwrap();
    let mut node = engine("started");
    node.ledgers = crate::state_start::ledgers(&state, [42; 32]).unwrap();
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
