// RE-001 #3914. Synthetic pre-aggregated snapshot and 20-byte set check.
use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
use std::io::{self, BufRead};

#[allow(dead_code)]
mod original {
    include!("probe.rs");

    pub fn test(list: &[[u8; 20]], votes: &[[u8; 20]], minimum: usize) -> bool {
        let threshold = Threshold {
            allowed: list.iter().copied().map(Key).collect(),
            minimum,
        };
        quorum(&11, &threshold, &votes.iter().copied().map(Key).collect())
    }
}

fn keys(text: &str) -> Vec<[u8; 20]> {
    text.split(',')
        .filter(|word| !word.is_empty())
        .map(|word| {
            assert_eq!(word.len(), 40);
            std::array::from_fn(|i| u8::from_str_radix(&word[2 * i..2 * i + 2], 16).unwrap())
        })
        .collect()
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let parts: Vec<_> = line.split('|').collect();
        let [weights, voters, allowed, votes, minimum] = parts.as_slice() else {
            panic!()
        };
        let mut epochs = SnapshotStore::new(11);
        epochs.insert_snapshot(EpochSnapshot {
            epoch: 11,
            entries: weights
                .split(',')
                .enumerate()
                .map(|(i, items)| ValidatorEntry {
                    key: [(i + 1) as u8; 32],
                    signer: [0; 20],
                    hot_address: [0; 20],
                    stake: items
                        .split('+')
                        .map(|s| s.parse().unwrap())
                        .fold(0u64, u64::saturating_add),
                })
                .collect(),
        });
        let selected = voters
            .split(',')
            .filter(|id| !id.is_empty())
            .map(|id| [id.parse().unwrap(); 32])
            .collect::<std::collections::BTreeSet<_>>();
        let stake = epochs.active_epoch_has_quorum(selected).unwrap();
        let pass = stake && original::test(&keys(allowed), &keys(votes), minimum.parse().unwrap());
        println!("{} {}", u8::from(stake), u8::from(pass));
    }
}
