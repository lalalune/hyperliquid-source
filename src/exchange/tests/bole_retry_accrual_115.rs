//! RE-001 #3914. The L1 uncapped quote calls the exchange interest helper
//! on the reserve produced by each trial, before testing the request bound.
use exchange::bole_reserve::{ReserveRecord, BOLE_SCALE as SCALE};
use l1_shared::bole_quote::{Leg, Reserve, Side, SingleTokenAccount};
use l1_shared::state_guards::BoleOperation::{Borrow, Repay, Supply, Withdraw};

const START: [u32; 3] = [(2024 << 13) | 22, 100, 0];

fn accrue(r: &mut Reserve, now: [u32; 3], rate: u64) -> [u32; 3] {
    accrue_from(r, START, now, rate, true)
}

fn accrue_from(
    r: &mut Reserve,
    start: [u32; 3],
    now: [u32; 3],
    rate: u64,
    interest: bool,
) -> [u32; 3] {
    let mut record = ReserveRecord([0; 176]);
    let base = if interest { SCALE } else { 0 };
    for (at, value) in [
        (0x18, r.cash),
        (0x20, r.realized_fees),
        (0x28, r.pending_fees),
        (0x40, r.borrow.total_shares),
        (0x58, r.borrow.index),
        (0x60, r.supply.total_shares),
        (0x78, r.supply.index),
        (0x80, base / 20),
        (0x88, base),
        (0x90, base / 5),
        (0x98, SCALE / 2),
    ] {
        record.0[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    for (dst, word) in record.0[160..172].chunks_exact_mut(4).zip(start) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    record.accrue_interest(now, rate);
    let state = record.state();
    r.cash = state.pool_cash_wei;
    r.realized_fees = state.realized_protocol_fee_wei;
    r.pending_fees = state.pending_protocol_fee_wei;
    r.supply.index = state.supply_index;
    r.borrow.index = state.borrow_index;
    record.time_words()
}

fn clock(s: &str) -> [u32; 3] {
    let mut parts = s.split(',');
    let words = std::array::from_fn(|_| parts.next().unwrap().parse().unwrap());
    assert_eq!(parts.next(), None);
    words
}

#[test]
fn timed_quotes() {
    let data =
        include_str!("../../../research/work-items/RE-001-i3914-bole-retries-115/accrual.txt");
    assert_eq!(data.lines().count(), 967);
    let leg = Leg {
        shares: 100,
        carried: 109,
    };
    let account = SingleTokenAccount {
        borrow: leg,
        supply: leg,
        ltv: Some(SCALE / 2),
        price: 5_000_000,
        check_utilization: false,
    };
    let side = Side {
        total_shares: 100,
        index: SCALE,
        cap: 3000,
        user_cap: 1000,
    };
    for row in data.lines().skip(1) {
        let f: Vec<_> = row.split_ascii_whitespace().collect();
        let value = |i: usize| f[i].parse::<u64>().unwrap();
        let op = [Borrow, Supply, Repay, Withdraw][value(0) as usize];
        let amount = (f[1] != "None").then(|| value(1));
        let now = clock(f[5]);
        let mut reserve = Reserve {
            cash: value(2),
            realized_fees: 3,
            pending_fees: 4,
            borrow: side,
            supply: side,
        };
        let debt = matches!(op, Borrow | Repay);
        let selected = if debt {
            &mut reserve.borrow
        } else {
            &mut reserve.supply
        };
        selected.total_shares = 200;
        let mut calls = 0;
        let result = account.quote_uncapped_with_accrual(&reserve, op, value(3), amount, |r| {
            calls += 1;
            assert_eq!((r.borrow.index, r.supply.index), (SCALE, SCALE), "{row}");
            accrue(r, now, value(4))
        });
        assert_eq!(calls, value(7), "{row}");
        match value(6) {
            0 | 1 => {
                let Ok(Some((change, last))) = result else {
                    panic!("no change for {row}")
                };
                let r = change.reserve;
                let active = if debt { r.borrow } else { r.supply };
                let expected: Vec<u64> = f[8].split(',').map(|v| v.parse().unwrap()).collect();
                assert_eq!(
                    expected,
                    [
                        change.moved,
                        change.leg.carried,
                        change.leg.shares,
                        active.total_shares,
                        r.cash,
                        r.realized_fees,
                        r.pending_fees
                    ],
                    "{row}"
                );
                assert_eq!(
                    [r.borrow.index, r.supply.index],
                    [value(9), value(10)],
                    "{row}"
                );
                assert_eq!(last, clock(f[11]), "{row}");
            }
            2 => assert_eq!(result, Ok(None), "{row}"),
            3 => assert!(result.is_err(), "{row}"),
            _ => panic!("unexpected tag {row}"),
        }
    }
}

#[test]
fn capped_settlement_accrues_only_the_trial_reserve() {
    use l1_shared::bole_quote::{Deposit, Outflow, TokenPosition};
    use l1_shared::state_guards::BoleSimulationMode::{Relaxed, Standard};

    let data = include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/clock.txt");
    assert_eq!(data.lines().count(), 1927);
    for row in data.lines().skip(1) {
        let f: Vec<_> = row.split_ascii_whitespace().collect();
        let value = |i: usize| f[i].parse::<u64>().unwrap();
        let op = value(0);
        let mode = [Standard, Relaxed][value(1) as usize];
        let cash = value(2);
        let rate = value(3);
        let now = clock(f[4]);
        let supplied = (f[5] != "None").then(|| value(5));
        let side = Side {
            total_shares: 350,
            index: SCALE,
            cap: 3000,
            user_cap: 1000,
        };
        let remaining = Side {
            total_shares: 1000,
            ..side
        };
        let mut reserve = Reserve {
            cash,
            realized_fees: 3,
            pending_fees: 4,
            borrow: side,
            supply: remaining,
        };
        let account = SingleTokenAccount {
            borrow: Leg {
                carried: 109,
                shares: if op == 2 && cash != 1800 { 150 } else { 100 },
            },
            supply: Leg {
                carried: 109,
                shares: 500,
            },
            ltv: Some(SCALE / 2),
            price: 5_000_000,
            check_utilization: false,
        };
        let mut calls = 0;
        let apply = |r: &mut Reserve| {
            calls += 1;
            assert_eq!((r.borrow.index, r.supply.index), (SCALE, SCALE), "{row}");
            accrue(r, now, rate)
        };
        let result = match op {
            1 | 2 => {
                // Both deposit inputs have 1,000 active shares and 350 on the opposite side.
                let (request, leg) = if op == 1 {
                    (Deposit::Supply(100), account.supply)
                } else {
                    std::mem::swap(&mut reserve.borrow, &mut reserve.supply);
                    (Deposit::Repay(100), account.borrow)
                };
                request.settle_with_accrual(Some(&reserve), leg, 20, supplied, apply)
            }
            0 | 3 => {
                let flow = if op == 0 {
                    Outflow::Borrow
                } else {
                    Outflow::Withdraw
                };
                TokenPosition::new(account, &reserve, 0, 0)
                    .unwrap()
                    .settle_with_accrual([], flow, mode, supplied, apply)
            }
            _ => panic!("op {row}"),
        };
        assert_eq!(calls, value(8), "{row}");
        match value(6) {
            1 => {
                let Ok(Some((change, published))) = result else {
                    panic!("{row} {result:?}")
                };
                let r = change.reserve;
                let active = if op % 2 == 0 { r.borrow } else { r.supply };
                let expected: Vec<u64> = f[9].split(',').map(|v| v.parse().unwrap()).collect();
                assert_eq!(
                    expected,
                    [
                        change.moved,
                        change.leg.shares,
                        change.leg.carried,
                        active.total_shares,
                        r.cash,
                        r.realized_fees,
                        r.pending_fees
                    ],
                    "{row}"
                );
                assert_eq!(
                    [r.borrow.index, r.supply.index],
                    [value(10), value(11)],
                    "{row}"
                );
                assert_eq!(published, clock(f[12]), "{row}");
            }
            2 => assert_eq!(result, Ok(None), "{row}"),
            3 => assert_eq!(result.unwrap_err() as u64, value(7), "{row}"),
            _ => panic!("tag {row}"),
        }
    }
}

#[test]
fn borrowing_observes_the_withdrawal_clock_and_indices() {
    use l1_shared::state_guards::{BoleAccess, BoleSimulationMode};
    let access = BoleAccess {
        block_borrow: false,
        require_supply_liquidity: false,
        enabled: true,
        block_borrow_and_withdraw: false,
    };
    let data =
        include_str!("../../../research/work-items/RE-001-i3914-bole-quote-115/preview-clock.txt");
    assert_eq!(data.lines().count(), 21);
    for row in data.lines().skip(1) {
        let f: Vec<_> = row.split_ascii_whitespace().collect();
        let relaxed = f[0] == "1";
        let now = clock(f[2]);
        let (mode, ltv, debt) = if relaxed {
            (BoleSimulationMode::Relaxed, 3 * SCALE / 4, 300)
        } else {
            (BoleSimulationMode::Standard, SCALE / 2 - 1, 100)
        };
        let account = SingleTokenAccount {
            borrow: Leg {
                carried: if relaxed { 109 } else { 0 },
                shares: debt,
            },
            supply: Leg {
                carried: if relaxed { 0 } else { 109 },
                shares: 500,
            },
            ltv: Some(ltv),
            price: 5_000_000,
            check_utilization: false,
        };
        let mut reserve = Reserve {
            cash: 1800,
            realized_fees: 3,
            pending_fees: 4,
            borrow: Side {
                total_shares: 350,
                index: SCALE,
                cap: u64::MAX,
                user_cap: u64::MAX,
            },
            supply: Side {
                total_shares: 1000,
                index: if relaxed { SCALE } else { SCALE + 1 },
                cap: u64::MAX,
                user_cap: u64::MAX,
            },
        };
        let active = if relaxed {
            &mut reserve.borrow
        } else {
            &mut reserve.supply
        };
        active.cap = 3000;
        active.user_cap = 1000;
        let mut clocks = Vec::new();
        let preview = account.preview_with_accrual(reserve, mode, access, START, |r, previous| {
            clocks.push(previous);
            accrue_from(r, previous, now, SCALE / 4, f[1] == "1")
        });
        assert_eq!(
            preview,
            (f[3].parse().unwrap(), f[5].parse().unwrap()),
            "{row}"
        );
        assert_eq!(
            clocks,
            f[6..].iter().map(|s| clock(s)).collect::<Vec<_>>(),
            "{row}"
        );
    }
}
