#![forbid(unsafe_code)]

use node115_execution_projection::{compact_five, row_selector};

#[test]
fn compact_five_projects_exact_five_byte_window_and_ignores_surrounding_bytes() {
    let mut row = [0xa5u8; compact_five::SOURCE_ROW_BYTES];
    let expected = [0x11, 0x22, 0x33, 0x44, 0x55];
    row[compact_five::PROJECTION_START..compact_five::PROJECTION_START + 5]
        .copy_from_slice(&expected);
    assert_eq!(compact_five::project_row(&row), expected);
}

#[test]
fn row_selector_handles_empty_singleton_and_last_max_tie_breaking() {
    let empty: [[u8; 32]; 0] = [];
    assert_eq!(row_selector::select_32(&empty, |a, b| a.cmp(b) as i8), None);

    let single = [[0x42u8; 32]];
    assert_eq!(row_selector::select_32(&single, |a, b| a.cmp(b) as i8), Some(0));

    // Matches Rust Iterator::max_by (#115): ties select the last maximal row.
    let tied = [[9u8; 32], [9u8; 32], [9u8; 32]];
    assert_eq!(row_selector::select_32(&tied, |a, b| a.cmp(b) as i8), Some(2));
}

#[test]
fn row_selector_picks_last_maximum_and_unique_maximum_across_positions() {
    let rows = [[1u8; 32], [5u8; 32], [3u8; 32], [5u8; 32]];
    assert_eq!(row_selector::select_32(&rows, |a, b| a.cmp(b) as i8), Some(3));
    let rev = [[9u8; 32], [4u8; 32], [2u8; 32]];
    assert_eq!(row_selector::select_32(&rev, |a, b| a.cmp(b) as i8), Some(0));
    let mid = [[2u8; 32], [9u8; 32], [4u8; 32]];
    assert_eq!(row_selector::select_32(&mid, |a, b| a.cmp(b) as i8), Some(1));
}
