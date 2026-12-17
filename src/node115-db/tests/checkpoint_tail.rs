use node115_db::db_home::{CheckpointCandidate, checkpoint_removal_paths};
use std::path::PathBuf;

#[test]
fn descending_unsigned_stable_tail() {
    let rows = || {
        [
            (0, "zero"),
            (7, "a"),
            (u64::MAX, "max"),
            (7, "b"),
            (1 << 63, "high"),
        ]
        .map(|(height, path)| CheckpointCandidate {
            height,
            path: path.into(),
        })
        .into()
    };
    let ordered = ["max", "high", "a", "b", "zero"].map(PathBuf::from);
    for keep in [0, 1, 2, 3, 4, 5, 6, usize::MAX] {
        assert_eq!(
            checkpoint_removal_paths(rows(), keep),
            ordered[keep.min(5)..]
        );
    }
}

#[test]
fn keep_counts_aliases_across_sort_dispatch() {
    for count in [0, 1, 2, 20, 21, 100, 102] {
        let rows = (0..count)
            .map(|i| CheckpointCandidate {
                height: i / 2,
                path: (i / 2).to_string().into(),
            })
            .collect();
        let keep = if count == 102 { 100 } else { 1 };
        let expected: Vec<_> = (0..count)
            .rev()
            .skip(keep)
            .map(|i| PathBuf::from((i / 2).to_string()))
            .collect();
        assert_eq!(checkpoint_removal_paths(rows, keep), expected);
    }
}
