//! RE-001 #3914. The L1 uncapped quote calls the exchange interest helper
//! on the reserve produced by each trial, before testing the request bound.
use exchange::bole_reserve::{ReserveRecord, BOLE_SCALE as SCALE};
use l1_shared::bole_quote::{Leg, Reserve, Side, SingleTokenAccount};
use l1_shared::state_guards::BoleOperation::{Borrow, Repay, Supply, Withdraw};

const START: [u32; 3] = [(2024 << 13) | 22, 100, 0];

fn accrue(r: &mut Reserve, now: [u32; 3], rate: u64) -> [u32; 3] {
    let mut record = ReserveRecord([0; 176]);
    for (at, value) in [
        (0x18, r.cash),
        (0x20, r.realized_fees),
        (0x28, r.pending_fees),
        (0x40, r.borrow.total_shares),
        (0x58, r.borrow.index),
        (0x60, r.supply.total_shares),
        (0x78, r.supply.index),
        (0x80, SCALE / 20),
        (0x88, SCALE),
        (0x90, SCALE / 5),
        (0x98, SCALE / 2),
    ] {
        record.0[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    for (dst, word) in record.0[160..172].chunks_exact_mut(4).zip(START) {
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
