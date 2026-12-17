use node115_staking::{
    DelegationState, ValidatorLifecycleState,
    snapshot::{
        history::{HistoryRows, StakeHistory},
        membership::{HistoryPolicy, StakeRow},
    },
};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let input: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [tree, last, interval, cap, round, clock] = input[..] else {
            panic!()
        };
        let keys = if last == 0 { vec![] } else { vec![1, last] };
        let rows = keys.into_iter().map(|key| (key, StakeRow::default()));
        let mut history = StakeHistory {
            anchor: 1,
            rows: if tree == 1 {
                HistoryRows::Tree(rows.collect())
            } else {
                HistoryRows::Ring(rows.collect())
            },
        };
        let mut state = ValidatorLifecycleState::default();
        for (i, k) in [0, 1, 1800, 1801, 1802, u64::MAX - 1, u64::MAX]
            .into_iter()
            .enumerate()
        {
            let mut signer = [4; 20];
            signer[19] = i as u8;
            state.retired_signer_rounds.insert(signer, k);
            state.retired_signer_owners.insert(signer, [9; 20]);
            state.retired_signers.insert(signer);
            state.jailed_signers.insert(signer);
        }
        state.retired_signers.insert([8; 20]);
        state.jailed_signers.insert([8; 20]);
        history.tick_retirements(
            &mut state,
            HistoryPolicy {
                interval,
                capacity: cap as usize,
            },
            round,
            clock,
            Some(7),
            &DelegationState::default(),
        );
        assert!(state.jailed_signers.remove(&[8; 20]) && state.retired_signers.remove(&[8; 20]));
        assert_eq!(state.jailed_signers, state.retired_signers);
        assert_eq!(
            state.retired_signers,
            state.retired_signer_owners.keys().copied().collect()
        );
        assert_eq!(
            state.retired_signers,
            state.retired_signer_rounds.keys().copied().collect()
        );
        let mask = state
            .retired_signers
            .iter()
            .fold(0u32, |bits, s| bits | (1 << s[19]));
        print!("{mask}");
        let emit = |(k, row): (u64, StakeRow)| print!(" {k}/{}", row.limit.unwrap_or(0));
        match history.rows {
            HistoryRows::Ring(r) => r.into_iter().for_each(emit),
            HistoryRows::Tree(t) => t.into_iter().for_each(emit),
        }
        println!();
    }
}
