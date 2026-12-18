// MIT. Independently authored public standard-library adapter for comparison.
#![crate_type = "lib"]
#[no_mangle]
#[inline(never)]
pub fn decimal_join(parts: &[&str], separator: &str) -> String {
    parts.join(separator)
}
