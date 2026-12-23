#[inline(never)]
pub fn format_prefixed(b: &[u8]) -> String {
    const_hex::encode_prefixed(b)
}
