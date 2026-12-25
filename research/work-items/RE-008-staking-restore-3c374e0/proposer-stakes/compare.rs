// Offline comparison against the separate #115 proposer projection.
#[allow(dead_code)]
#[path = "../../RE-008-proposer-selection-115/rust/lib.rs"]
mod reference;
use node115_staking::snapshot::{
    history::{HistoryRows, StakeHistory, StakingHistories},
    membership::HistoryPolicy,
};
fn keys(mask: u8) -> Vec<reference::Key> {
    (0..4)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| [i; 20])
        .collect()
}
fn main() {
    let policy = HistoryPolicy {
        interval: 1,
        capacity: 4,
    };
    let mut count = 0;
    for mask in 0..16 {
        let blocked = keys(mask);
        let h = StakingHistories {
            jail_policy: policy,
            stake_policy: policy,
            jailed: HistoryRows::Tree([(1, blocked.iter().copied().collect())].into()),
            stakes: StakeHistory {
                anchor: 0,
                rows: HistoryRows::Ring(Default::default()),
            },
        };
        for other in 0..16 {
            let extra = keys(other);
            for bits in 0usize..125 {
                let rows: Vec<_> = keys(7)
                    .into_iter()
                    .enumerate()
                    .map(|(i, k)| {
                        (
                            k,
                            [0, 999, 1000, 1001, u64::MAX][bits / 5usize.pow(i as u32) % 5],
                        )
                    })
                    .collect();
                let w = StakeHistory {
                    anchor: 2,
                    rows: HistoryRows::Ring([(2, rows.iter().copied().collect())].into()),
                };
                let got = h
                    .proposer_stakes(1, &w, 100, &extra.iter().copied().collect())
                    .unwrap();
                let want = reference::prepare(&blocked, &extra, &rows).unwrap();
                assert_eq!(got.total, want.total);
                assert_eq!(got.deduction, want.threshold);
                assert!(got.combined.into_iter().eq(want.members));
                assert!(
                    got.weights
                        .keys()
                        .copied()
                        .eq(want.adjusted.iter().map(|x| x.0))
                );
                for (k, v) in got.weights {
                    assert!(rows.contains(&(k, v)));
                }
                count += 1;
            }
        }
    }
    println!("{count} cases passed");
}
