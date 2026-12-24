//! The transaction-index text reader of #115 (`0x26e6440`, string arm
//! `0x26e65f3..0x26e6a4d`; evidence in RE-012-node115-tx-index-text).

/// Read an index as #115 does: hexadecimal after a lowercase `0x`, decimal
/// otherwise. Both forms take one leading `+` and any number of leading zeros.
/// `0X1` has no prefix here, so it fails as a decimal number.
pub fn parse_tx_index_text(text: &str) -> Option<usize> {
    match text.strip_prefix("0x") {
        Some(digits) => usize::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}
