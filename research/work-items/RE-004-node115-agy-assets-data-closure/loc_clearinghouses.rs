// Line-aligned core::panic::Location::caller() probe for pointer-reached filename 0x434c18:
// l1/src/dex_registry/clearinghouses.rs:11:29 (filename len 37, NUL-terminated 38 B at 0x434c18)
#![forbid(unsafe_code)]
#![allow(dead_code)]




#[inline(never)]
pub fn clearinghouses_panic_location() -> &'static core::panic::Location<'static> {
    /* 12345678901234567 */ core::panic::Location::caller()
}
