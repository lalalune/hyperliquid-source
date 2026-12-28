//! Node #115 direct update records include amount and holding even on failure.
use l1_shared::bole_quote::{Reserve, Side};
use l1_shared::state_guards::BoleOperation::{Borrow, Repay, Supply, Withdraw};

#[test]
fn reserve_changes_and_error_side_effects() {
    let data =
        include_str!("../../../research/work-items/RE-001-i3914-bole-update-115/updates.txt");
    assert_eq!(data.lines().count(), 1 + 2 * 608);
    for (i, row) in data.lines().skip(1).enumerate() {
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        let word = |i: usize| fields[i].parse::<u64>().unwrap();
        let op = [Borrow, Supply, Repay, Withdraw][word(0) as usize];
        let (mut amount, mut held, mut alerts) = (word(2), word(3), 0u64);
        let active = Side {
            total_shares: word(4),
            index: word(5),
            cap: word(7),
            user_cap: word(8),
        };
        let other = Side {
            total_shares: 17,
            index: 19,
            cap: 23,
            user_cap: 29,
        };
        let (borrow, supply) = if matches!(op, Borrow | Repay) {
            (active, other)
        } else {
            (other, active)
        };
        let mut pool = Reserve {
            cash: word(6),
            realized_fees: 31,
            pending_fees: 37,
            borrow,
            supply,
        };
        let result = if i % 2 == 0 {
            pool.apply_capped(op, word(1) != 0, &mut amount, &mut held, || alerts += 1)
                .map_err(|err| err as u8)
        } else {
            pool.apply_uncapped(op, &mut amount, &mut held, || alerts += 1)
                .map_err(|err| err as u8)
        };
        assert_eq!(
            (amount, held, alerts),
            (word(10), word(11), word(12)),
            "{row}"
        );
        if word(9) == 0 {
            let side = match op {
                Borrow | Repay => &mut pool.borrow,
                Supply | Withdraw => &mut pool.supply,
            };
            side.total_shares = word(13);
            pool.cash = word(14);
            assert_eq!(result, Ok(pool), "{row}");
        } else {
            assert_eq!(result, Err(u8::try_from(word(9)).unwrap()), "{row}");
        }
    }
}
