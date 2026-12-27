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
