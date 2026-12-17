//! Hex text accepted by the node #115 CID address reader.

const ADDRESS_BYTES: usize = 20;

/// Decode a 20-byte address as in the #115 address reader at 0x150d640.
/// The pre-decode errors preserve the reader’s messages. Hex errors use a local label.
pub fn parse_address20(text: &str) -> Result<[u8; ADDRESS_BYTES], &'static str> {
    let body = text.strip_prefix("0x").unwrap_or(text);
    let prefix_len = body
        .len()
        .checked_sub(2 * ADDRESS_BYTES)
        .ok_or("string too short to be Address")?;
    // 0x150d690 rejects a split inside UTF-8 before scanning the padding.
    let (padding, digits) = body.split_at_checked(prefix_len).ok_or("invalid Address")?;
    if padding.bytes().any(|b| b != b'0') {
        return Err("leading characters of Address string must be '0'");
    }
    let mut bytes = [0; ADDRESS_BYTES];
    let nibble = |b| char::from(b).to_digit(16).ok_or("invalid hex nibble");
    for (slot, pair) in bytes.iter_mut().zip(digits.as_bytes().chunks_exact(2)) {
        *slot = ((nibble(pair[0])? << 4) | nibble(pair[1])?) as u8;
    }
    Ok(bytes)
}
