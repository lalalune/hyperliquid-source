use node115_abci::engine::{
    EvmCheckpointEntry as Entry, MARKED_FOR_DELETION_MARKER, select_evm_checkpoint_entries,
};
use std::fs;
use std::mem::{offset_of, size_of};

#[test]
fn native_row_layout_and_marker_branch_keep_order() {
    assert_eq!(size_of::<Entry>(), 32);
    assert_eq!(offset_of!(Entry, dir), 0);
    assert_eq!(offset_of!(Entry, height), 24);
    let root = std::env::temp_dir().join(format!("abci-filter-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let marked = root.join("marked");
    let ordinary = root.join("plain 🦀");
    fs::create_dir(&marked).unwrap();
    fs::create_dir(&ordinary).unwrap();
    fs::write(marked.join(MARKED_FOR_DELETION_MARKER), b"keep").unwrap();
    fs::create_dir(ordinary.join(MARKED_FOR_DELETION_MARKER)).unwrap();
    let row = |dir: &std::path::Path, height| Entry {
        dir: dir.to_str().unwrap().to_owned(),
        height,
    };
    let input = vec![
        row(&ordinary, 9),
        row(&marked, 0),
        row(&ordinary, 10),
        row(&ordinary, 21),
        row(&ordinary, 20),
        row(&ordinary, 0),
        row(&marked, u64::MAX),
        row(&ordinary, 10),
    ];
    let buffer = input.as_ptr();
    let mut warnings = Vec::new();
    let selected = select_evm_checkpoint_entries(input, 10, 22, 20, |entry| {
        warnings.push(entry.clone());
    });
    assert_eq!(warnings, [row(&ordinary, 9), row(&ordinary, 0)]);
    assert_eq!(
        selected,
        [
            row(&marked, 0),
            row(&ordinary, 10),
            row(&ordinary, 20),
            row(&marked, u64::MAX),
            row(&ordinary, 10),
        ]
    );
    assert_eq!(selected.as_ptr(), buffer);
    assert_eq!(
        fs::read(marked.join(MARKED_FOR_DELETION_MARKER)).unwrap(),
        b"keep"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unsigned_bounds_and_empty_windows() {
    let max = u64::MAX;
    for (min, exclusive, inclusive, expected, low) in [
        (0, 0, max, vec![], vec![]),
        (0, 1, max, vec![0], vec![]),
        (1, 2, 0, vec![], vec![0]),
        (1, max, max, vec![1, max - 1], vec![0]),
        (max, max, max, vec![], vec![0, 1, max - 1]),
    ] {
        let input = [0, 1, max - 1, max]
            .map(|height| Entry {
                dir: format!("/dev/null/{height}"),
                height,
            })
            .into();
        let mut warnings = Vec::new();
        let output = select_evm_checkpoint_entries(input, min, exclusive, inclusive, |entry| {
            warnings.push(entry.height)
        });
        assert_eq!(
            output.iter().map(|e| e.height).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(warnings, low);
    }
    assert!(select_evm_checkpoint_entries(vec![], max, 0, 0, |_| unreachable!()).is_empty());
}
