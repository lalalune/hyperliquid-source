use node115_db::db_home::{CheckpointCandidate, checkpoint_removal_paths};
use std::path::PathBuf;

#[test]
fn distinct_paths_survive_equal_height_boundaries() {
    // Keep paths distinguishable even when duplicate directory aliases
    // would have been canonicalized by the filesystem scanner.
    let heights = [u64::MAX, 1 << 63, 42, 0];
    for count in [21, 31, 32, 33, 63, 64, 65, 127, 128, 129, 257] {
        for stride in [0, 1, 3] {
            let rows = || {
                (0..count)
                    .map(|i| CheckpointCandidate {
                        height: heights[(stride * i) % heights.len()],
                        path: PathBuf::from(format!("row-{i}")),
                    })
                    .collect::<Vec<_>>()
            };
            let mut expected = Vec::new();
            for height in heights {
                for row in rows() {
                    if row.height == height {
                        expected.push(row.path);
                    }
                }
            }
            for keep in 0..=count + 1 {
                assert_eq!(
                    checkpoint_removal_paths(rows(), keep),
                    expected[keep.min(count)..],
                    "len={count} stride={stride} keep={keep}"
                );
            }
        }
    }
}
