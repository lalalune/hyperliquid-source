// MIT. Explicit helper boundary; no target-byte implementation.
#[inline(never)]
pub fn contains(needle: &str, haystack: &str) -> bool { haystack.contains(needle) }
