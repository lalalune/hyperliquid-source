#![allow(dead_code)]
// A second promotion in the same unit changes the inlining of Vec::drop.
include!("../RE-001-foundation-wide-promotion/types.rs");
include!("types.rs");
include!("rows.rs");

#[unsafe(no_mangle)]
pub fn upstream() {
    exercise()
}
