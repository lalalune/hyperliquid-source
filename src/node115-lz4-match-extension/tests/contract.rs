//! Target-grounded boundary and adversarial tests for node #115's LZ4 forward
//! match extension helper (RE-012-lz4-match-extension-115, VA 0x477e7c0..0x477e941).

use node115_lz4_match_extension::{Boundary, extend};

#[test]
fn boundary_errors_preserve_cursor_and_enforce_precedence() {
    // Source shorter than 6 bytes is rejected before cursor checks
    let mut cursor = 99;
    assert_eq!(
        extend(&[1; 5], &[1; 10], &mut cursor, 99),
        Err(Boundary::SourceShorterThanSix)
    );
    assert_eq!(cursor, 99);

    // Left cursor past left.len() - 6 -> LeftCursor (precedes RightCursor)
    let mut cursor = 5;
    assert_eq!(
        extend(&[0; 10], &[0; 2], &mut cursor, 99),
        Err(Boundary::LeftCursor)
    );
    assert_eq!(cursor, 5);

    // Right cursor past right.len() -> RightCursor
    let mut cursor = 4;
    assert_eq!(
        extend(&[0; 10], &[0; 4], &mut cursor, 5),
        Err(Boundary::RightCursor)
    );
    assert_eq!(cursor, 4);

    // Exact empty limit (cursor == left.len() - 6 or right_cursor == right.len()) succeeds with 0
    let mut cursor = 4;
    assert_eq!(extend(&[0; 10], &[0; 10], &mut cursor, 0), Ok(0));
    assert_eq!(cursor, 4);
}

#[test]
fn leaves_last_six_left_bytes_unused_even_when_all_bytes_match() {
    let left = vec![0x77u8; 22];
    let right = vec![0x77u8; 30];
    let mut cursor = 0;
    // limit = min(22 - 6, 30) = 16 (two full 8-byte qword steps)
    assert_eq!(extend(&left, &right, &mut cursor, 0), Ok(16));
    assert_eq!(cursor, 16);
}

#[test]
fn qword_xor_mismatch_finds_exact_byte_position_for_every_lane() {
    for diff_lane in 0..8usize {
        let left = vec![0x11u8; 24];
        let mut right = vec![0x11u8; 24];
        // Place difference in the second 8-byte block (offset 8 + diff_lane)
        right[8 + diff_lane] ^= 0x80;

        let mut cursor = 0;
        assert_eq!(extend(&left, &right, &mut cursor, 0), Ok(8 + diff_lane));
        assert_eq!(cursor, 8 + diff_lane);
    }
}

#[test]
fn scalar_tail_handles_sub_qword_matches_and_aliased_overlapping_inputs() {
    // Sub-8-byte remaining limit (left len 13 -> limit 7)
    let left = b"abcdefgXXXXXX";
    let mut right = b"abcdeZZ".to_vec();
    let mut cursor = 0;
    assert_eq!(extend(left, &right, &mut cursor, 0), Ok(5));
    assert_eq!(cursor, 5);

    // Exact match through scalar tail
    right[5..7].copy_from_slice(b"fg");
    let mut cursor = 0;
    assert_eq!(extend(left, &right, &mut cursor, 0), Ok(7));
    assert_eq!(cursor, 7);

    // Aliased buffer (distance 1 overlapping run, standard LZ4 RLE pattern)
    let buf = vec![0xAAu8; 30];
    let mut cursor = 5;
    // left_remaining = 30 - 6 - 5 = 19, right_remaining = 30 - 4 = 26 -> matches 19
    assert_eq!(extend(&buf, &buf, &mut cursor, 4), Ok(19));
    assert_eq!(cursor, 24);
}
