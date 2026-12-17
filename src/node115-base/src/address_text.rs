//! Hex text accepted by the node #115 CID address reader.

const ADDRESS_BYTES: usize = 20;

/// Successful 20-byte value projection of the #115 address reader at 0x150d640.
/// Its fixed-width suffix makes whitespace impossible in a successful decode.
pub fn parse_address20(text: &str) -> Result<[u8; ADDRESS_BYTES], &'static str> {
    let body = text.strip_prefix("0x").unwrap_or(text).as_bytes();
    let prefix_len = body
        .len()
        .checked_sub(2 * ADDRESS_BYTES)
        .ok_or("address too short")?;
    let (padding, digits) = body.split_at(prefix_len);
    if padding.iter().any(|&b| b != b'0') {
        return Err("nonzero address padding");
    }
    let mut bytes = [0; ADDRESS_BYTES];
    let nibble = |b| char::from(b).to_digit(16).ok_or("invalid hex nibble");
    for (slot, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
        *slot = ((nibble(pair[0])? << 4) | nibble(pair[1])?) as u8;
    }
    Ok(bytes)
}
