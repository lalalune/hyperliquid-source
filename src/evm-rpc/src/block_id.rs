//! Decoded string arm of the positional storage BlockId visitor at 0x26e38cf.
use crate::forwarder::decode_nibble;
use node115_block_number_text::{parse_number_text, NumberSelector, ParseError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockIdText {
    Number(NumberSelector),
    Hash([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockIdTextError {
    Number(ParseError),
    HashLength,
    HashDigit,
}

/// Parse string content after JSON unescaping. A hash-shaped string always
/// takes the fixed-width path, even if its numeric value would fit in a u64.
pub fn parse_block_id_text(text: &str) -> Result<BlockIdText, BlockIdTextError> {
    if text.len() != 66 {
        return parse_number_text(text)
            .map(BlockIdText::Number)
            .map_err(BlockIdTextError::Number);
    }
    // The fixed decoder strips only lowercase 0x before checking output size.
    let digits = text
        .strip_prefix("0x")
        .ok_or(BlockIdTextError::HashLength)?;
    let mut hash = [0; 32];
    for (out, pair) in hash.iter_mut().zip(digits.as_bytes().chunks_exact(2)) {
        let high = decode_nibble(pair[0]).ok_or(BlockIdTextError::HashDigit)?;
        let low = decode_nibble(pair[1]).ok_or(BlockIdTextError::HashDigit)?;
        *out = (high << 4) | low;
    }
    Ok(BlockIdText::Hash(hash))
}
