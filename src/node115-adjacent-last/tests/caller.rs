#[path = "../caller.rs"]
mod caller;
use caller::{compact_for_storage, sort_plan, SortPlan, Storage};

#[test]
fn sort_flag_and_output_use_different_lengths() {
    let mut rows = [[0; 32]; 65];
    for (i, row) in rows.iter_mut().enumerate() {
        row[19] = i as u8;
    }
    assert_eq!(sort_plan(rows.len()), SortPlan::Stack { flag: false });
    assert_eq!(compact_for_storage(&mut rows), Storage::Tree(65));
    rows[64][19] = 63;
    rows[64][20] = 77;
    assert_eq!(compact_for_storage(&mut rows), Storage::Ring(64));
    assert_eq!((rows[63][20], rows[64][20]), (77, 0));
}

#[test]
fn scratch_plateau_ends_on_an_odd_count() {
    assert_eq!(sort_plan(128), SortPlan::Stack { flag: false });
    for (rows, bytes) in [
        (129, 4128),
        (250_000, 8_000_000),
        (500_000, 8_000_000),
        (500_001, 8_000_032),
    ] {
        assert_eq!(sort_plan(rows), SortPlan::Heap { bytes });
    }
    assert_eq!(sort_plan(usize::MAX), SortPlan::CapacityOverflow);
}
