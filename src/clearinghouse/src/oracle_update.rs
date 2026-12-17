//! Oracle update checks preceding validation in node #115 at 0x2d35a80.
//! See RE-007-oracle-update-dispatch-115/rust-bounds for the observed tags.

/// Check the result of 0x2d357d0 before asking 0x294ab40 for the ring count.
/// The book count is the word at book +0x10 and the limit is at context +0x78.
/// Success only means the caller can proceed to validation at 0x22e5380.
/// Errors are the raw u16 tags written at 0x2d35b41 and 0x2d35e79.
pub fn check_update_bounds(
    classification: u64,
    book_count: u64,
    limit: u64,
    ring_count: impl FnOnce() -> u64,
) -> Result<(), u16> {
    if classification > 9 {
        return Err(0xd2);
    }
    if book_count.saturating_add(ring_count()) >= limit {
        return Err(0xdd);
    }
    Ok(())
}
