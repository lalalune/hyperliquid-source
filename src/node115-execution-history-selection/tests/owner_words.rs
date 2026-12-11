use node115_execution_history_selection::{advance_owner_words, FlatHistory, InvalidRing};

fn row<const N: usize>(word: u64, payload: u8) -> [u8; N] {
    let mut r = [payload; N];
    r[..8].copy_from_slice(&word.to_le_bytes());
    r
}
fn ring<const N: usize>(slots: &[[u8; N]], head: usize, len: usize) -> FlatHistory<'_, N> {
    FlatHistory { slots, head, len }
}

#[test]
fn uses_separate_cutoffs_and_skips_only_empty_wide_rows() {
    // Reverse visitation 1,0,3,2; the 999 slots are beyond the first cutoff failure.
    let short = [row(16, 0), row(12, 0), row(999, 1), row(10, 1)];
    let wide = [row(108, 1), row(u64::MAX, 0), row(999, 1), row(100, 0)];
    assert_eq!(
        advance_owner_words([10, 100], ring(&short, 2, 4), ring(&wide, 2, 4)),
        Ok([16, 108])
    );
    assert_eq!(
        advance_owner_words([16, 200], ring(&short, 2, 4), ring(&wide, 2, 4)),
        Ok([16, 200])
    );
}

#[test]
fn equal_keys_and_suffixes_cannot_change_either_stored_word() {
    let short = [row(u64::MAX, 3), row(u64::MAX, 99)];
    let wide = [row(1 << 63, 3), row(1 << 63, 99)];
    let new = advance_owner_words([0, 0], ring(&short, 0, 2), ring(&wide, 0, 2)).unwrap();
    assert_eq!(new, [u64::MAX, 1 << 63]);
    // Feeding the written words back as cutoffs terminates at equality.
    assert_eq!(
        advance_owner_words(new, ring(&short, 2, 2), ring(&wide, 2, 2)),
        Ok(new)
    );
}

#[test]
fn preserves_each_empty_side_and_reports_invalid_rings() {
    let short = [row(100, 0)];
    let wide = [row(255, 1)];
    assert_eq!(
        advance_owner_words([8, 9], ring(&[], 99, 0), ring(&wide, 0, 1)),
        Ok([8, 255])
    );
    assert_eq!(
        advance_owner_words([8, 9], ring(&short, 0, 1), ring(&[], 99, 0)),
        Ok([100, 9])
    );
    assert_eq!(
        advance_owner_words([8, 9], ring(&short, 0, 1), ring(&wide, 3, 1)),
        Err(InvalidRing::HeadOutsideSingleWrap)
    );
}
