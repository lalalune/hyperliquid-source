// Line-aligned core::panic::Location::caller() probe for 0x648b978:
// l1/src/dex_registry/dex_registry.rs:37:48 (filename len 35, NUL-terminated 36 B at 0x44e909)
#![forbid(unsafe_code)]
#![allow(dead_code)]






























#[inline(never)]
pub fn dex_registry_panic_location() -> &'static core::panic::Location<'static> {
    /* 123456789012345678901234567890123456 */ core::panic::Location::caller()
}
