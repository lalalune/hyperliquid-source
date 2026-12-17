use node115_abci::engine::{
    EvmCheckpointEntry as Row, TarredCheckpointError::*, select_tarred_evm_checkpoints as select,
};
use std::cell::RefCell;

fn rows(heights: &[u64]) -> Vec<Row> {
    heights
        .iter()
        .enumerate()
        .map(|(i, &height)| Row {
            dir: format!("d{i}"),
            height,
        })
        .collect()
}

#[test]
fn no_match_stops_before_any_marker() {
    for heights in [&[][..], &[0, 1000, u64::MAX]] {
        let mut keys = Vec::new();
        let result = select(
            rows(heights),
            |key| {
                keys.push(key.to_owned());
                key == "01000"
            },
            |_| panic!(),
            |_| panic!(),
        );
        assert_eq!(result, Err(NoCheckpointFromYesterday));
        if !heights.is_empty() {
            assert_eq!(keys, ["0", "1000", "18446744073709551615"]);
        }
    }
}

#[test]
fn independent_scans_can_fail_on_either_pass() {
    for first in [false, true] {
        let calls = RefCell::new(Vec::new());
        let result = select(
            rows(&[1, 2]),
            |_| true,
            |path| {
                let mut seen = calls.borrow_mut();
                seen.push(path.to_owned());
                first && seen.len() == 1
            },
            |_| panic!(),
        );
        assert_eq!(result, Err(NoTarredCheckpoint));
        let mut expected = vec!["d0/TAR_COMPLETE", "d1/TAR_COMPLETE"];
        if first {
            expected.push("d0/TAR_COMPLETE");
        }
        assert_eq!(*calls.borrow(), expected);
    }
}

#[test]
fn first_membership_is_exclusive_and_last_tar_is_inclusive() {
    let input = rows(&[0, 1, 2, 3, 4, 5, u64::MAX]);
    for (key, expected) in [
        ("3", vec![1, 2, 5]),
        ("18446744073709551615", vec![1, 2, 3, 5]),
    ] {
        let mut warnings = Vec::new();
        let output = select(
            input.clone(),
            |k| k == key || k == "18446744073709551615",
            |path| {
                matches!(
                    path,
                    "d1/TAR_COMPLETE" | "d3/TAR_COMPLETE" | "d5/MARKED_FOR_DELETION"
                )
            },
            |row| warnings.push(row.height),
        )
        .unwrap();
        assert_eq!(warnings, [0]);
        assert_eq!(
            output.iter().map(|r| r.height).collect::<Vec<_>>(),
            expected
        );
    }
}

#[test]
fn same_tar_checked_twice_even_when_interval_empty() {
    let calls = RefCell::new(Vec::new());
    let output = select(
        rows(&[0]),
        |k| k == "0",
        |path| {
            calls.borrow_mut().push(path.to_owned());
            true
        },
        |_| panic!(),
    )
    .unwrap();
    assert_eq!(output, rows(&[0]));
    assert_eq!(
        *calls.borrow(),
        [
            "d0/TAR_COMPLETE",
            "d0/TAR_COMPLETE",
            "d0/MARKED_FOR_DELETION"
        ]
    );
}
