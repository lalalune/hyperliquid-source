// SPDX-License-Identifier: MIT
//! RE-010 #3924. `reserveRequestWeight` against the interpreted code of #115 in
//! RE-010-i3924-reserve-request-weight-blocks: what the wrapper, the balance, the debit
//! and the fee post left, for each row of the table.
use super::*;
use crate::block_actions::reserve_weight::Request;
use crate::leverage::Choice;
use crate::trades::Held;
use vaults::deposit::PROTECTED_VAULT_SET_B;

const VECTORS: &str = include_str!("../../../../../research/work-items/RE-010-i3924-reserve-request-weight-blocks/results.tsv");

/// The name of an account in the table.
fn user(name: &str) -> Address {
    match name {
        "H" => PROTECTED_VAULT_SET_B[0],
        name => [name.as_bytes()[0]; 20],
    }
}

/// The rows of a cell, each with its account.
fn rows(cell: &str) -> impl Iterator<Item = (Address, Vec<&str>)> {
    cell.split(',').filter(|row| *row != "-").map(|row| {
        let mut words = row.split(':');
        (user(words.next().unwrap()), words.collect())
    })
}

/// The main DEX, where nothing is due, with the price and the cap of the table, and the routes of a fee.
fn world(shares: &str, rest: &str, price: f64) -> Ledgers {
    let mut ledgers = Ledgers::new(ChainName::Testnet);
    ledgers.begin_block.bucket_millis = 10_000;
    let perps = &mut ledgers.perps;
    let (name, mark_px) = ("ABC".into(), 1_000);
    perps.markets.push(PerpMarket { name, sz_decimals: 2, margin_table: 50, oracle_px: mark_px, mark_px });
    let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
    perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
    let terms = TradeTerms {
        fee_rates: [0.0; 2],
        quote_price: price,
        fee_shares: rows(shares).map(|(who, rate)| (who, rate[0].parse().unwrap())).collect(),
        fee_remainder: user(rest),
        max_withdraw_leverage: 10,
    };
    perps.trading = Some(Trading::new(terms, BucketGuard::new(0), BucketGuard::new(0)));
    ledgers
}

fn restarted(ledgers: &Ledgers) -> Ledgers {
    Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap()
}

#[test]
fn a_block_leaves_what_the_target_leaves() {
    let mut lines = VECTORS.lines();
    let first = lines.next().unwrap();
    let hlp = first.strip_prefix("# H is ").unwrap().split(',').next().unwrap();
    assert_eq!(crate::engine::parse_hex_20(&format!("0x{hlp}")), Some(user("H")));
    let mut counts = BTreeMap::new();
    for line in lines.skip(1) {
        let cells: Vec<_> = line.split('\t').collect();
        let [_, payer, weight, to, cash, hold, held, ust, shares, rest, price, restricted, tag, left @ ..] = &cells[..] else {
            panic!("{line}")
        };
        let [cash_after, fee_value, ust_after] = left else { panic!("{line}") };
        let payer = user(payer);
        let mut ledgers = world(shares, rest, price.parse().unwrap());
        ledgers.perps.balances = rows(cash).map(|(who, row)| (who, row[0].parse().unwrap())).collect();
        for (who, row) in rows(hold) {
            ledgers.perps.reserve(who, row[0].parse().unwrap());
        }
        for (who, row) in rows(held) {
            let (size, leverage) = (row[0].parse().unwrap(), row[1].parse().unwrap());
            ledgers.perps.leverages.insert((who, 0), Choice { is_cross: row[2] == "0", leverage, margin_table: 50 });
            ledgers.perps.trading.as_mut().unwrap().hold(who, 0, Held { size, ..Held::default() });
        }
        ledgers.restricted = rows(restricted).map(|(who, _)| who).collect();
        for (who, row) in rows(ust) {
            // The table starts after the admission, which charges 1 to the signer.
            let weight = row[0].parse::<u64>().unwrap() - u64::from(who == payer);
            ledgers.replay.usage.insert(who, ExpiryUsage { weight, last_charge: None });
            ledgers.replay.reserve(who, row[1].parse().unwrap());
        }
        let mut ledgers = restarted(&ledgers);
        let before = ledgers.perps.trading.clone().unwrap();
        let beneficiary = (*to != "-").then(|| user(to));
        let step = Step::ReserveWeight(Request { weight: weight.parse().unwrap(), beneficiary });
        let tag = u16::from_str_radix(tag.strip_prefix("0x").unwrap(), 16).unwrap();
        let expected = if tag == 0 { APPLIED } else { ActionResult::Rejected(tag) };
        assert_eq!(at(&mut ledgers, START, vec![(payer, START, step)]), [expected], "{line}");
        let ledgers = restarted(&ledgers);
        let left: BTreeMap<_, _> = rows(cash_after).map(|(who, row)| (who, row[0].parse::<i64>().unwrap())).collect();
        assert_eq!(ledgers.perps.balances, left, "{line}");
        let trading = ledgers.perps.trading.as_ref().unwrap();
        assert_eq!(trading.fee_value().to_string(), *fee_value, "{line}");
        for (who, _) in rows(held) {
            assert_eq!(trading.position(&who, 0), before.position(&who, 0), "{line}");
        }
        let mut users = 0;
        for (who, row) in rows(ust_after) {
            let words = [ledgers.replay.charged(&who), ledgers.replay.reserved(&who)];
            assert_eq!(words.map(|word| word.to_string()), row[..], "{line}");
            users += 1;
        }
        assert_eq!(ledgers.replay.usage.len(), users, "{line}");
        *counts.entry(tag).or_insert(0) += 1;
    }
    assert_eq!(counts, [(0, 41), (0x35, 13), (0x36, 4), (0x120, 2), (0x154, 6)].into());
}

/// The rows that hl-node does not record are those of users with an account, or of an old ledger. A block that
/// asks for one is refused, and gives no `0x36`.
#[test]
fn a_user_whose_row_may_be_missing_refuses_the_block() {
    let mut ledgers = world("-", "Z", 1.0);
    ledgers.perps.balances = [(OWNER, 1_000_000)].into();
    let buy = |beneficiary| vec![(OWNER, START, Step::ReserveWeight(Request { weight: 1, beneficiary }))];
    let unknown = Err("action 0: whether #115 has a row for the user of this weight is not known".to_owned());
    let missing = Ok(vec![ActionResult::Rejected(action_dispatch::checks::MISSING_USER)]);
    assert_eq!(try_at(&mut restarted(&ledgers), START, buy(Some(USER))), missing);
    let mut perpetual = restarted(&ledgers);
    perpetual.perps.balances.insert(USER, 0);
    let mut spot = restarted(&ledgers);
    spot.spot.user_states.entry(USER).or_default();
    let mut old = restarted(&ledgers);
    old.coverage.rows = false;
    for mut ledgers in [perpetual, spot, old] {
        assert_eq!(try_at(&mut restarted(&ledgers), START, buy(Some(USER))), unknown);
        // The signer has a row from this very action.
        assert_eq!(at(&mut ledgers, START, buy(None)), [APPLIED]);
        assert_eq!(ledgers.replay.reserved, [(OWNER, 1)].into());
    }
}

/// None of the calls of `rows.tsv` is for what names these users, so #115 has no row for them. `userRole` does not
/// answer for them (`NodeEngine::is_mentioned`).
#[test]
fn a_user_that_something_else_names_has_no_row() {
    let mut ledgers = world("-", "Z", 1.0);
    ledgers.perps.balances = [(OWNER, 1_000_000)].into();
    let [staker, builder, validator, contract] = [1, 2, 3, 4].map(|n| [n; 20]);
    ledgers.withdrawals.user_balances.insert(staker, 1);
    ledgers.collected_builder_fees.insert(builder, 1);
    ledgers.l1_validators.members.insert(validator);
    ledgers.evm.set_contract(contract, [5; 32], vec![]);
    for user in [staker, builder, validator, contract, [0x22; 20], [0xff; 20]] {
        let mut ledgers = restarted(&ledgers);
        let buy = || Step::ReserveWeight(Request { weight: 1, beneficiary: Some(user) });
        assert_eq!(at(&mut ledgers, START, vec![(OWNER, START, buy())]), [ActionResult::Rejected(0x36)]);
        // An action of its own gives it one.
        let rows = vec![(user, START + 1, Step::Noop), (OWNER, START + 1, buy())];
        assert_eq!(at(&mut ledgers, START + 1, rows), [ActionResult::Noop, APPLIED]);
        assert_eq!(restarted(&ledgers).replay.reserved, [(user, 1)].into());
    }
}

/// `0x285d0bd` inserts the row of a new sub-account, and a deposit from the bridge marks one (`0x2c01127`).
#[test]
fn a_sub_account_and_a_marked_account_have_a_row() {
    let mut ledgers = traded();
    let (sub, marked) = (sub_account(0, START), [0x5a; 20]);
    let buy = |beneficiary| Step::ReserveWeight(Request { weight: 7, beneficiary: Some(beneficiary) });
    assert_eq!(at(&mut ledgers, START, vec![(OWNER, START + 9, buy(sub))]), [ActionResult::Rejected(0x36)]);
    ledgers.l1_validators.unpaid.insert(marked);
    let actions = [create("a"), buy(sub), buy(marked)];
    let results = [ActionResult::SubAccountCreated(sub), APPLIED, APPLIED];
    assert_eq!(stored(&mut ledgers, OWNER, START, actions), results);
    assert_eq!(restarted(&ledgers).replay.reserved, [(sub, 7), (marked, 7)].into());
    // An older hl-node did not store the row of the sub-account, and still counted all moves.
    assert_eq!(ledgers.replay.usage.remove(&sub), Some(ExpiryUsage::default()));
    assert!(ledgers.coverage.rows);
    assert_eq!(stored(&mut ledgers, OWNER, START + 1_000, [buy(sub)]), [APPLIED]);
    assert_eq!(ledgers.replay.reserved(&sub), 14);
}

/// The two requirements of the plan, and the start from a state file, which has neither.
#[test]
fn a_state_without_a_dex_or_its_fee_routes_refuses_the_block() {
    let buy = L1Action::ReserveRequestWeight { weight: 1, destination: None }.encode(ContainerMode::Map).unwrap();
    let body = NamedAction::parse(&buy).unwrap();
    let planned = |ledgers: &Ledgers| plan_step(&buy, &body, ChainName::Testnet, ledgers).map(drop);
    let refused = Err("reserveRequestWeight is not implemented".to_owned());
    let mut ledgers = world("-", "Z", 1.0);
    assert_eq!(planned(&ledgers), Ok(()));
    ledgers.perps.trading = None;
    assert_eq!(planned(&ledgers), refused);
    let mut ledgers = world("-", "Z", 1.0);
    ledgers.perps.markets.clear();
    assert_eq!(planned(&ledgers), refused);
}

/// Field `r` of the rows. A block on such a state does not run the action, and a file written later has
/// `r` as it was, also with the ledger of an older hl-node that did not keep it.
#[test]
fn a_state_file_gives_the_weight_and_refuses_the_action() {
    let mut state = node115_abci::state::named_checkpoint_typed::decode_named_checkpoint(state_orders::START).unwrap();
    let ust = &mut state.locus.ust.rows;
    assert!(ust.len() > 2);
    for (n, (_, row)) in (0..).zip(ust.iter_mut()) {
        row.r = n * 1_000;
    }
    let mut node = state_orders::Node::new(state.clone());
    for (user, row) in &state.locus.ust.rows {
        assert_eq!(node.ledgers.replay.reserved(&user.0), row.r);
    }
    assert_eq!(node.ledgers.replay.reserved.len(), state.locus.ust.rows.len() - 1);
    let user = state.locus.ust.rows[1].0.0;
    let time_ms = node.ledgers.replay.time_ms + 1_000;
    let plan = |step| Plan {
        chain: ChainName::Testnet,
        time_ms,
        sub_ms_ns: 0,
        bundles: Vec::new(),
        actions: vec![Planned {
            context: ActionContext { chain: ChainSelector::Testnet, nonce: time_ms, vault_address: None, expires_after: None },
            signer: Ok(user),
            known_user: false,
            named: None,
            multi_sig: None,
            broadcaster: None,
            step,
        }],
    };
    let buy = Step::ReserveWeight(Request { weight: 1, beneficiary: None });
    let error = plan(buy).check_started(&node.ledgers).unwrap_err();
    assert_eq!(error, "action 0: it needs more of the state file than hl-node uses");
    assert_eq!(node.run(plan(Step::Noop)).unwrap(), [ActionResult::Noop]);
    let weights = |node: &state_orders::Node| node.after().locus.ust.rows.iter().map(|(_, row)| row.r).collect::<Vec<_>>();
    let expected: Vec<_> = state.locus.ust.rows.iter().map(|(_, row)| row.r).collect();
    assert_eq!(weights(&node), expected);
    node.ledgers.replay.reserved.clear();
    assert_eq!(weights(&node), expected);
}

/// `Ledgers::encode` of a ledger with every field, before the reserve had a section: at 33e378f808, and at
/// a4ad5d854b, which has four more sections. The one for failed transfers is newer than both. Each loads, and stays as it is until a user buys weight.
#[test]
fn ledgers_of_before_load_byte_for_byte() {
    let older = include_bytes!("../../../../../research/work-items/RE-010-i3924-reserve-request-weight-blocks/older-ledger.bin");
    let main = include_bytes!("../../../../../research/work-items/RE-010-i3924-reserve-request-weight-blocks/main-ledger.bin");
    // The zeros are the sections without anything in them: classes, builders, the four parts of spot trades, the
    // relationships of vaults and the failed transfers. The newer one has all but the last.
    for (old, between) in [(&older[..], &[0; 8][..]), (&main[..], &[0])] {
        let mut ledgers = Ledgers::decode(ChainName::Testnet, old).unwrap();
        assert_eq!(ledgers.spot_trades.volumes.is_empty(), between.len() > 1);
        assert_eq!(ledgers.vaults.rows.values().all(|row| row.children.is_empty()), between.len() > 1);
        assert!(ledgers.replay.reserved.is_empty());
        assert_eq!(ledgers.encode(), old);
        // Nothing bought is nothing stored.
        ledgers.replay.reserve(USER, 0);
        assert_eq!(ledgers.encode(), old);
        ledgers.replay.reserve(USER, 5);
        assert_eq!(ledgers.encode(), [old, between, &[1], &USER, &[5]].concat());
        assert_eq!(restarted(&ledgers).replay.reserved, [(USER, 5)].into());
        // Two spellings of a state without a reserve are refused.
        for more in [vec![0], [&[1][..], &USER, &[0]].concat()] {
            assert!(Ledgers::decode(ChainName::Testnet, &[old, between, &more].concat()).is_err());
        }
    }
}

/// The failed transfers to the EVM have the section before. Each of the two can be there without the other.
#[test]
fn the_reserve_and_the_failed_transfers_are_told_apart() {
    let transfer = evm::system_transactions::Erc20Transfer {
        wei: evm::u256::U256([7, 0, 0, 0]),
        token: 1,
        system_address: [1; 20],
        contract: [2; 20],
        user: [3; 20],
        data: None,
    };
    let of = |failed: Option<usize>, weight: u64| {
        let mut ledgers = with_owner();
        ledgers.l1_to_evm =
            failed.map(|count| L1ToEvm { failed: vec![transfer.clone(); count].into(), ..Default::default() });
        ledgers.replay.reserve(USER, weight);
        ledgers
    };
    for failed in [None, Some(0), Some(1), Some(2)] {
        for weight in [0, 5] {
            let ledgers = of(failed, weight);
            let back = restarted(&ledgers);
            assert_eq!(back.l1_to_evm, ledgers.l1_to_evm, "{failed:?} {weight}");
            assert_eq!(back.replay.reserved.get(&USER).copied().unwrap_or(0), weight, "{failed:?} {weight}");
            // Without a reserve the file is that of an hl-node without the section.
            let (with, without) = (ledgers.encode(), of(failed, 0).encode());
            let gap: &[u8] = if failed.unwrap_or(0) == 0 { &[0] } else { &[] };
            if weight != 0 {
                assert!(with.ends_with(&[gap, &[1], &USER, &[5]].concat()), "{failed:?}");
                assert!(with.starts_with(&without), "{failed:?}");
            }
        }
    }
    // Failed transfers need the state that they came from.
    let (with, without) = (of(Some(1), 5).encode(), of(Some(0), 5).encode());
    let rows = L1ToEvm { failed: vec![transfer.clone()].into(), ..Default::default() }.encode_failed();
    let tail = [&[0, 1][..], &USER, &[5]].concat();
    assert!(with.ends_with(&[&rows[..], &tail[1..]].concat()));
    let none = of(None, 5).encode();
    let forged = [&none[..none.len() - tail.len()], &rows, &tail[1..]].concat();
    assert!(Ledgers::decode(ChainName::Testnet, &none).is_ok() && Ledgers::decode(ChainName::Testnet, &without).is_ok());
    assert_eq!(Ledgers::decode(ChainName::Testnet, &forged).err().unwrap(), "failed transfers without EVM state");
}
