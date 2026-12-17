//! Work callback entry snapshots from the #115 instruction comparison.
#[path = "../work_record.rs"]
mod callback;
use callback::work_record;

#[test]
fn sentinel_uses_presence_instead_of_ranges() {
    assert_eq!(work_record([1 << 63, 0, 7, 9]), [0, 0, 0, 7, 0, 0, 0, 7, 0]);
    assert_eq!(
        work_record([1 << 63, 4656, 7, 9]),
        [1, 0, 4656, 7, 1, 0, 4656, 7, 9]
    );
}

#[test]
fn empty_exact_end_and_split() {
    assert_eq!(
        work_record([8, 4656, 7, 0]),
        [2, 4656, 4656, 4656, 4656, 0, 4656, 4656, 0]
    );
    assert_eq!(
        work_record([8, 4656, 8, 1]),
        [2, 4656, 4696, 4656, 4656, 0, 4696, 4656, 0]
    );
    assert_eq!(
        work_record([8, 4656, 7, 2]),
        [2, 4936, 4976, 4656, 4696, 0, 4976, 4656, 1]
    );
}
