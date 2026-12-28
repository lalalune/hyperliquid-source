//! Differential fixtures from #115 0x2c62820, through 0x2bbf970 and equal-clock accrual.
use l1_shared::bole_quote::{Deposit, Leg, Reserve, Side};

#[test]
fn compare_deposit_quotes() {
    let data = include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/vectors.txt");
    assert_eq!(data.lines().skip(1).count(), 384);
    let trials =
        include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/settlement.txt");
    assert_eq!(trials.lines().skip(1).count(), 1514);
    let mut trials = trials.lines().skip(1).peekable();
    for (i, row) in data.lines().skip(1).enumerate() {
        let f: Vec<_> = row.split_ascii_whitespace().collect();
        let value = |i: usize| f[i].parse::<u64>().unwrap();
        let leg = Leg {
            shares: value(2),
            carried: value(3),
        };
        let active = Side {
            total_shares: value(4),
            cap: value(5),
            user_cap: value(6),
            index: value(7),
        };
        let other = Side {
            total_shares: value(8),
            cap: u64::MAX,
            user_cap: u64::MAX,
            index: 100_000_000_000_000,
        };
        let (op, borrow, supply) = match value(0) {
            1 => (Deposit::Supply(value(1)), other, active),
            2 => (Deposit::Repay(value(1)), active, other),
            _ => panic!("{row}"),
        };
        let reserve = Reserve {
            cash: value(9),
            realized_fees: value(10),
            pending_fees: value(11),
            borrow,
            supply,
        };
        // Both metadata decimal fields are zero in the target fixture.
        let min = 100_000_000u64.div_ceil(value(12));
        let registered = (value(13) != 0).then_some(&reserve);
        if registered.is_some() {
            let capped = op.capped_amount(&reserve, leg, min);
            let expected = f[15].split(',').next().unwrap().parse::<u64>().ok();
            assert_eq!(capped.ok(), expected, "{row}");
        }
        let project = |change: l1_shared::bole_quote::Change| {
            let r = change.reserve;
            let total = match op {
                Deposit::Supply(_) => {
                    assert_eq!(r.borrow, other);
                    r.supply.total_shares
                }
                Deposit::Repay(_) => {
                    assert_eq!(r.supply, other);
                    r.borrow.total_shares
                }
            };
            let words = [
                change.moved,
                change.leg.shares,
                change.leg.carried,
                total,
                r.cash,
                r.realized_fees,
                r.pending_fees,
            ];
            words.map(|v| v.to_string()).join(",")
        };
        let (tag, result) = match op.quote_same_time(registered, leg, min) {
            Err(_) => (3, String::from("-")),
            Ok(None) => (2, String::from("-")),
            Ok(Some(change)) => (0, project(change)),
        };
        let prefix = format!("{i} ");
        let mut found = false;
        while let Some(trial) = trials.next_if(|line| line.starts_with(&prefix)) {
            let fields: Vec<_> = trial.split_ascii_whitespace().collect();
            let supplied = (fields[1] != "None").then(|| fields[1].parse().unwrap());
            let actual = match op.settle_same_time(registered, leg, min, supplied) {
                Err(e) => format!("3 {} -", e as u8),
                Ok(None) => "2 - -".to_owned(),
                Ok(Some(change)) => format!("0 - {}", project(change)),
            };
            assert_eq!(actual, fields[2..].join(" "), "{row} / {trial}");
            found = true;
        }
        assert!(found, "{row}");
        assert_eq!(tag, value(19), "{row}");
        assert_eq!(result, f[20], "{row}");
    }
    assert!(trials.next().is_none());
}

#[test]
fn single_token_outflows_match_quotes_and_in_place_simulation() {
    use l1_shared::bole_quote::{Outflow, SingleTokenAccount};
    use l1_shared::state_guards::{BoleAccess, BoleSimulationMode};
    let data = include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/outflow.txt");
    assert_eq!(data.lines().skip(1).count(), 504);
    let preview =
        include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/sequence.txt");
    let requested =
        include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/requested.txt");
    let mut trials = requested.lines();
    let amounts = trials.next().unwrap();
    assert_eq!(amounts, "index None 0 1 19 20 100 109 500 501 1001 1801");
    let requests: Vec<Option<u64>> = amounts
        .split_ascii_whitespace()
        .skip(1)
        .map(|v| (v != "None").then(|| v.parse().unwrap()))
        .collect();
    let mut outputs = preview.lines().skip(1);
    for (index, row) in data.lines().skip(1).enumerate() {
        let amounts: Vec<u64> = outputs
            .next()
            .unwrap()
            .split_ascii_whitespace()
            .map(|w| w.parse().unwrap())
            .collect();
        assert_eq!(amounts[0], index as u64);
        assert_eq!(amounts[1].saturating_add(amounts[2]), amounts[3]);
        let f: Vec<_> = row.split_ascii_whitespace().collect();
        let n = |i: usize| f[i].parse::<u64>().unwrap();
        let op = match n(0) {
            0 => Outflow::Borrow,
            3 => Outflow::Withdraw,
            _ => panic!("{row}"),
        };
        let mode = match n(1) {
            0 => BoleSimulationMode::Standard,
            1 => BoleSimulationMode::Relaxed,
            _ => panic!("{row}"),
        };
        let active = Side {
            total_shares: if op == Outflow::Borrow { n(6) } else { n(7) },
            index: n(9),
            cap: 3000,
            user_cap: 1000,
        };
        let other = Side {
            total_shares: if op == Outflow::Borrow { n(7) } else { n(6) },
            index: 100_000_000_000_000,
            cap: u64::MAX,
            user_cap: u64::MAX,
        };
        let (borrow, supply) = if op == Outflow::Borrow {
            (active, other)
        } else {
            (other, active)
        };
        let r = Reserve {
            cash: n(8),
            realized_fees: 3,
            pending_fees: 4,
            borrow,
            supply,
        };
        let a = SingleTokenAccount {
            check_utilization: n(2) != 0,
            ltv: (f[3] != "None").then(|| n(3)),
            price: n(10),
            borrow: Leg {
                shares: n(4),
                carried: if op == Outflow::Borrow { 109 } else { 0 },
            },
            supply: Leg {
                shares: n(5),
                carried: if op == Outflow::Withdraw { 109 } else { 0 },
            },
        };
        let project = |c: l1_shared::bole_quote::Change| {
            let next = c.reserve;
            let side = if op == Outflow::Borrow {
                next.borrow
            } else {
                next.supply
            };
            let values = [
                c.moved,
                c.leg.shares,
                c.leg.carried,
                side.total_shares,
                next.cash,
                next.realized_fees,
                next.pending_fees,
            ];
            values.map(|w| w.to_string()).join(",")
        };
        let success = u64::from(a.ltv.is_some());
        let (tag, state) = match a.quote_same_time(&r, op, mode) {
            Err(_) => (3, "-".to_owned()),
            Ok(None) => (2, "-".to_owned()),
            Ok(Some(c)) => (success, project(c)),
        };
        let mut actual = vec![index.to_string()];
        for &request in &requests {
            assert_eq!(
                a.settle_same_time(None, op, mode, request),
                Err(l1_shared::bole_quote::SettlementError::Rejected)
            );
            let out = match a.settle_same_time(Some(&r), op, mode, request) {
                Err(error) => format!("R{}", error as u8),
                Ok(None) => "N".to_owned(),
                Ok(Some(c)) => format!("{success},{}", project(c)),
            };
            actual.push(out);
        }
        assert_eq!(actual.join(" "), trials.next().unwrap(), "{row}");
        for (enabled, blocked) in [(false, false), (true, true), (true, false)] {
            let access = BoleAccess {
                block_borrow: false,
                require_supply_liquidity: false,
                enabled,
                block_borrow_and_withdraw: blocked,
            };
            let expected_preview = if enabled && !blocked {
                (amounts[1], amounts[3])
            } else {
                (0, 0)
            };
            assert_eq!(
                a.preview_same_time(r, mode, access),
                expected_preview,
                "{row}"
            );
            let (mut account, mut reserve) = (a, r);
            let moved = account.simulate_same_time(&mut reserve, op, mode, access);
            let (mut expected, mut pool) = (a, r);
            let mut amount = 0;
            if enabled && !blocked && n(16) < 2 {
                let words: Vec<u64> = f[17].split(',').map(|w| w.parse().unwrap()).collect();
                let (leg, side) = match op {
                    Outflow::Borrow => (&mut expected.borrow, &mut pool.borrow),
                    Outflow::Withdraw => (&mut expected.supply, &mut pool.supply),
                };
                amount = words[0];
                leg.shares = words[1];
                leg.carried = words[2];
                side.total_shares = words[3];
                pool.cash = words[4];
                pool.realized_fees = words[5];
                pool.pending_fees = words[6];
            }
            assert_eq!((moved, account, reserve), (amount, expected, pool), "{row}");
        }
        assert_eq!((tag, state), (n(16), f[17].to_owned()), "{row}");
    }
    assert!(outputs.next().is_none());
    assert!(trials.next().is_none());
}

#[test]
fn portfolio_outflows_keep_debt_when_skipping_active_collateral() {
    let rows =
        include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/portfolio.txt");
    assert_eq!(rows.lines().count(), 477);
    check_portfolios(rows, false);
}

#[test]
fn mixed_decimals_in_health_and_minimum() {
    let rows =
        include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/decimals.txt");
    assert_eq!(rows.lines().count(), 293);
    check_portfolios(rows, true);
}

fn check_portfolios(rows: &str, scaled: bool) {
    use l1_shared::bole_quote::{Outflow, SingleTokenAccount, TokenPosition};
    use l1_shared::state_guards::BoleSimulationMode;
    const ONE: u64 = 100_000_000_000_000;
    for row in rows.lines().skip(1) {
        let cols: Vec<_> = row.split_ascii_whitespace().collect();
        let op = match cols[0] {
            "0" => Outflow::Borrow,
            "3" => Outflow::Withdraw,
            _ => panic!("{row}"),
        };
        let mode = match cols[1] {
            "0" => BoleSimulationMode::Standard,
            "1" => BoleSimulationMode::Relaxed,
            _ => panic!("{row}"),
        };
        let tokens: Vec<_> = cols[3]
            .split('/')
            .enumerate()
            .map(|(i, token)| {
                let f: Vec<_> = token.split(',').collect();
                let n = |j: usize| f[j].parse::<u64>().unwrap();
                let side = |which, total_shares| {
                    let active = op == which;
                    Side {
                        total_shares,
                        cap: if active { 3000 } else { u64::MAX },
                        user_cap: if active { 1000 } else { u64::MAX },
                        index: if active || i != 0 { n(4) } else { ONE },
                    }
                };
                let leg = |which, shares, carried| Leg {
                    shares,
                    carried: if i != 0 {
                        carried
                    } else if op == which {
                        109
                    } else {
                        0
                    },
                };
                (
                    SingleTokenAccount {
                        check_utilization: cols[2] == "1",
                        ltv: (f[0] != "None").then(|| n(0)),
                        price: n(3),
                        borrow: leg(Outflow::Borrow, n(1), 34),
                        supply: leg(Outflow::Withdraw, n(2), 56),
                    },
                    Reserve {
                        cash: 1800,
                        realized_fees: 3,
                        pending_fees: 4,
                        borrow: side(Outflow::Borrow, 350),
                        supply: side(Outflow::Withdraw, 1000),
                    },
                )
            })
            .collect();
        let (&(token, pool), others) = tokens.split_first().unwrap();
        assert!(TokenPosition::new(token, &pool, 4, 3).is_none());
        assert!(TokenPosition::new(token, &pool, 0, 20).is_none());
        let positions: Vec<_> = tokens
            .iter()
            .zip(cols[3].split('/'))
            .map(|(&(account, ref reserve), row)| {
                let d: Vec<u8> = row.split(',').skip(5).map(|v| v.parse().unwrap()).collect();
                let [sz, wei] = if scaled {
                    d.try_into().unwrap()
                } else {
                    [0, 0]
                };
                TokenPosition::new(account, reserve, sz, wei).unwrap()
            })
            .collect();
        assert_eq!(cols.len(), 9);
        for (i, amount) in [None, Some(1), Some(100), Some(499), Some(500)]
            .into_iter()
            .enumerate()
        {
            let result =
                positions[0].settle_same_time(positions[1..].iter().copied(), op, mode, amount);
            if !scaled {
                assert_eq!(
                    result,
                    token.settle_portfolio_same_time(&pool, others, op, mode, amount)
                );
            }
            let actual = match result {
                Err(error) => format!("R{}", error as u8),
                Ok(None) => "N".to_owned(),
                Ok(Some(c)) => {
                    let r = c.reserve;
                    let side = if op == Outflow::Borrow {
                        r.borrow
                    } else {
                        r.supply
                    };
                    [
                        u64::from(token.ltv.is_some()),
                        c.moved,
                        c.leg.shares,
                        c.leg.carried,
                        side.total_shares,
                        r.cash,
                        r.realized_fees,
                        r.pending_fees,
                    ]
                    .map(|v| v.to_string())
                    .join(",")
                }
            };
            assert_eq!(actual, cols[4 + i], "{row} {amount:?}");
        }
    }
}
