use node115_staking::{
    ActiveValidatorStake, DelegationState,
    snapshot::{
        history::{HistoryRows, StakeHistory},
        membership::StakeRow,
    },
};
use std::{
    collections::VecDeque,
    io::{self, BufRead},
};
fn main() {
    for line in io::stdin().lock().lines() {
        let input: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [tree, n, key, cap, limit] = input[..] else {
            panic!()
        };
        let mut rows = VecDeque::with_capacity(n as usize);
        for _ in 0..n / 2 {
            rows.push_back((0, StakeRow::default()));
        }
        for k in 0..n {
            if k >= n - n / 2 {
                rows.pop_front();
            }
            rows.push_back((2 * k, StakeRow::default()));
        }
        let mut history = StakeHistory {
            anchor: 19,
            rows: if tree == 1 {
                HistoryRows::Tree(rows.into_iter().collect())
            } else {
                HistoryRows::Ring(rows)
            },
        };
        let mut live = DelegationState::default();
        live.active_stakes.insert(
            [9; 20],
            ActiveValidatorStake {
                epoch_min_stake: key,
                current_stake: u64::MAX,
            },
        );
        history.capture(
            key,
            (limit != 3).then_some(limit as usize),
            &live,
            cap as usize,
        );
        live.active_stakes.clear();
        let mut line = String::new();
        let mut emit = |k: &u64, row: &StakeRow| {
            line.push_str(&format!(" {k}"));
            if let Some(stake) = row.active.get(&[9; 20]) {
                line.push_str(&format!(
                    "/{:?}/{}/{}",
                    row.limit, stake.epoch_min_stake, stake.current_stake
                ));
            }
        };
        match history.rows {
            HistoryRows::Ring(r) => {
                for (k, v) in &r {
                    emit(k, v)
                }
                println!("R {}{}", history.anchor, line);
            }
            HistoryRows::Tree(t) => {
                for (k, v) in &t {
                    emit(k, v)
                }
                println!("T {}{}", history.anchor, line);
            }
        }
    }
}
