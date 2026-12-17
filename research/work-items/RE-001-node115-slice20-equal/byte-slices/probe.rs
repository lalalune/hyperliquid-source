#![no_std]
#[path = "../../../../src/node115-slice20-equal/byte_slices.rs"]
mod model;

#[unsafe(no_mangle)]
pub fn selected(tag: u64, a: &[u8], b: &[u8]) -> Option<bool> {
    model::compare(tag, a, b)
}
