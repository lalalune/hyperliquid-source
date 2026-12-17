//! Linux x86-64 #115 0x3d5dab0, pinned rustc 1.95.0 allocation behavior.
use node115_db::db_home::{CheckpointCandidate, checkpoint_removal_paths};
use std::path::PathBuf;

#[test]
fn capacity_tracks_input_storage_even_when_all_rows_are_kept() {
    // 32-byte source allocation divided into whole 24-byte destinations.
    for (capacity, expected) in [
        (0, 0),
        (1, 1),
        (2, 2),
        (3, 4),
        (4, 5),
        (5, 6),
        (6, 8),
        (21, 28),
    ] {
        for len in 0..=capacity {
            for keep in [0, 1, len, usize::MAX] {
                let mut rows = Vec::with_capacity(capacity);
                rows.extend((0..len).map(|i| CheckpointCandidate {
                    height: i as u64,
                    path: PathBuf::new(),
                }));
                let base = rows.as_ptr().addr();
                let paths = checkpoint_removal_paths(rows, keep);
                assert_eq!(paths.capacity(), expected);
                assert_eq!(paths.len(), len.saturating_sub(keep));
                if capacity != 0 && capacity % 3 == 0 {
                    assert_eq!(paths.as_ptr().addr(), base);
                }
            }
        }
    }
}

#[test]
fn moved_paths_keep_distinct_buffers_through_sort_and_skip() {
    let rows: Vec<_> = [0, u64::MAX, 1, 1, 2]
        .into_iter()
        .map(|height| CheckpointCandidate {
            height,
            path: PathBuf::from("same"),
        })
        .collect();
    let ptr = |path: &PathBuf| path.as_os_str().as_encoded_bytes().as_ptr().addr();
    let expected = [2, 3, 0].map(|i| ptr(&rows[i].path));
    let paths = checkpoint_removal_paths(rows, 2);
    assert_eq!(paths.iter().map(ptr).collect::<Vec<_>>(), expected);
}
