//! Decisions observed in the separate and inlined #115 BOLE simulation paths.
use l1_shared::state_guards::{BoleOperation, BoleSimulationMode};

#[test]
fn settlement_modes_match_valuation_and_utilization_branches() {
    let data = include_str!("../../../research/work-items/RE-001-i3914-bole-levels-115/levels.tsv");
    assert_eq!(data.lines().skip(1).count(), 66);
    for row in data.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let word = |i: usize| fields[i].parse::<u64>().unwrap();
        let optional = |i: usize| (fields[i] != "-").then(|| word(i));
        let mode = match word(0) {
            0 => BoleSimulationMode::Standard,
            1 => BoleSimulationMode::Relaxed,
            _ => panic!("{row}"),
        };
        let debt = word(2);
        let sums = [word(3), word(4), word(5)];
        let (target, minimum) = mode.selectors();
        assert_eq!(
            (u64::from(target), u64::from(minimum)),
            (word(7), word(8)),
            "{row}"
        );
        assert_eq!(mode.utilization_limit(), word(9), "{row}");
        assert_eq!(mode.collateral_weight(optional(1)), optional(10), "{row}");
        assert_eq!(mode.conversion_input(debt, sums), word(11), "{row}");
        assert_eq!(
            u64::from(mode.accepts_health(debt, sums)),
            word(12),
            "{row}"
        );
        assert_eq!(
            u64::from(mode.accepts_utilization(word(6))),
            word(13),
            "{row}"
        );
    }
}

#[test]
fn updated_reserve_controls_health_check() {
    use BoleOperation::*;
    let data = include_str!("../../../research/work-items/RE-001-i3914-bole-levels-115/gates.tsv");
    assert_eq!(data.lines().skip(1).count(), 8);
    for row in data.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let operation = [Borrow, Supply, Repay, Withdraw][fields[0].parse::<usize>().unwrap()];
        for value in [0, u64::MAX] {
            let ltv = (fields[1] == "1").then_some(value);
            assert_eq!(
                operation.needs_updated_health(ltv),
                fields[2] == "1",
                "{row}"
            );
        }
    }
}
