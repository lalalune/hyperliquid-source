#[inline(never)]
pub fn exempt(key: &[u8; 20]) -> bool {
    spot::EXEMPT_KEYS.contains(key)
}
