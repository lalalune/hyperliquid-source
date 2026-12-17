//! Failure paths of the CID value parser at #115 VA 0x150d640.

use node115_shortstring_intern::ROW_VALUE_LEN;

/// Local labels for the branches before native error allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressError {
    TooShort,
    SplitCodePoint,
    NonzeroPadding,
    /// Offset in bytes from the start of the inner hex iterator.
    InvalidHex {
        character: char,
        offset: usize,
    },
    /// Includes both early exhaustion and an unmatched high nibble.
    InvalidHexLength,
}

/// Pass to [node115_shortstring_intern::build_rows] to retain the first rejected row and its reason.
pub fn parse_cid_address(text: &str) -> Result<[u8; ROW_VALUE_LEN], AddressError> {
    use AddressError::*;
    let body = text.strip_prefix("0x").unwrap_or(text);
    let cut = body.len().checked_sub(2 * ROW_VALUE_LEN).ok_or(TooShort)?;
    // 0x150d690 checks the split before inspecting any leading characters.
    let (padding, tail) = body.split_at_checked(cut).ok_or(SplitCodePoint)?;
    if !padding.bytes().all(|b| b == b'0') {
        return Err(NonzeroPadding);
    }

    // The second prefix test at 0x150d73c resets the error offset. A short
    // decode can still encounter an invalid character before exhaustion.
    let digits = tail.strip_prefix("0x").unwrap_or(tail);
    let mut out = [0; ROW_VALUE_LEN];
    let mut count = 0;
    for (offset, character) in digits.char_indices() {
        if matches!(character, ' ' | '\t' | '\r' | '\n') {
            continue;
        }
        let nibble = character
            .to_digit(16)
            .ok_or(InvalidHex { character, offset })? as u8;
        let byte = &mut out[count / 2];
        *byte = (*byte << 4) | nibble;
        count += 1;
    }
    if count != 2 * ROW_VALUE_LEN {
        return Err(InvalidHexLength);
    }
    Ok(out)
}
