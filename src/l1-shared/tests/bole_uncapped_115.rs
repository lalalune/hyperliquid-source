//! Uncapped retry closure at 0x2bb52a0 with the actual 0x2bba100 maximum.
use l1_shared::bole_quote::{Leg, Reserve, Side, SingleTokenAccount};
use l1_shared::state_guards::BoleOperation::{Borrow, Repay, Supply, Withdraw};

#[test]
fn same_time_accounting() {
    let data =
        include_str!("../../../research/work-items/RE-001-i3914-bole-retries-115/accounting.txt");
    assert_eq!(data.lines().count(), 881);
    for row in data.lines().skip(1) {
        let f: Vec<_> = row.split_ascii_whitespace().collect();
        let value = |i: usize| f[i].parse::<u64>().unwrap();
        let optional = |i: usize| (f[i] != "None").then(|| value(i));
        let op = [Borrow, Supply, Repay, Withdraw][value(0) as usize];
        let leg = Leg {
            carried: 109,
            shares: value(2),
        };
        let user = SingleTokenAccount {
            borrow: leg,
            supply: leg,
            price: 5_000_000,
            ltv: optional(9),
            check_utilization: false,
        };
        let active = Side {
            total_shares: value(3),
            index: value(5),
            cap: value(7),
            user_cap: value(8),
        };
        let other = Side {
            total_shares: 100,
            index: 100_000_000_000_000,
            cap: 3000,
            user_cap: 1000,
        };
        let debt = matches!(op, Borrow | Repay);
        let (borrow, supply) = if debt {
            (active, other)
        } else {
            (other, active)
        };
        let mut reserve = Reserve {
            cash: value(4),
            realized_fees: 3,
            pending_fees: 4,
            borrow,
            supply,
        };
        if optional(1).is_none() {
            let maximum = user.uncapped_maximum(&reserve, op, value(6)).ok();
            for base in f[14].split(',') {
                assert_eq!(maximum, base.parse::<u64>().ok(), "maximum {row}");
            }
        }
        let result = user.quote_uncapped_same_time(&reserve, op, value(6), optional(1));
        match value(10) {
            0 | 1 => {
                let actual = result
                    .unwrap_or_else(|_| panic!("refused {row}"))
                    .unwrap_or_else(|| panic!("empty {row}"));
                let expected: Vec<u64> = f[12].split(',').map(|v| v.parse().unwrap()).collect();
                assert_eq!(actual.moved, expected[0], "{row}");
                assert_eq!(
                    actual.leg,
                    Leg {
                        carried: expected[1],
                        shares: expected[2]
                    },
                    "{row}"
                );
                let side = if debt {
                    &mut reserve.borrow
                } else {
                    &mut reserve.supply
                };
                side.total_shares = expected[3];
                reserve.cash = expected[4];
                reserve.realized_fees = expected[5];
                reserve.pending_fees = expected[6];
                assert_eq!(actual.reserve, reserve, "{row}");
            }
            2 => assert_eq!(result, Ok(None), "{row}"),
            3 => assert!(result.is_err(), "{row} {result:?}"),
            _ => panic!("{row}"),
        }
    }
}

#[test]
fn uncapped_maximum_checks_each_unweighted_position_value() {
    use l1_shared::bole_quote::Refused;
    const ONE: u64 = 100_000_000_000_000;
    const LIMIT: u64 = u64::MAX / 100;
    let reserve = Reserve {
        cash: 1000,
        realized_fees: 3,
        pending_fees: 4,
        borrow: Side {
            total_shares: 100,
            index: ONE,
            cap: 3000,
            user_cap: 1000,
        },
        supply: Side {
            total_shares: LIMIT,
            index: ONE,
            cap: u64::MAX,
            user_cap: u64::MAX,
        },
    };
    for ltv in [None, Some(ONE / 2)] {
        for debt in [false, true] {
            for quantity in [LIMIT - 1, LIMIT, LIMIT + 1] {
                let leg = |shares| Leg {
                    carried: 109,
                    shares,
                };
                let token = SingleTokenAccount {
                    price: 100,
                    ltv,
                    check_utilization: false,
                    borrow: leg(if debt { quantity } else { 100 }),
                    supply: leg(if debt { 100 } else { quantity }),
                };
                let maximum = if debt { 100 } else { 1000 };
                let expected = if quantity < LIMIT {
                    Ok(maximum)
                } else {
                    Err(Refused)
                };
                assert_eq!(token.uncapped_maximum(&reserve, Withdraw, 100), expected);
            }
        }
    }
}
