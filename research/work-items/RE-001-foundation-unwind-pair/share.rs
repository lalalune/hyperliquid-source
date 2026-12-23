#![allow(dead_code)]
include!("types.rs");
include!("rows.rs");
#[unsafe(no_mangle)]
pub fn upstream() {
    exercise()
}
