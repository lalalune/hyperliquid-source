//! Opaque Rust call boundary for the object comparison. No target code executes.
#![forbid(unsafe_code)]

pub struct Context(pub fn(u64, u64) -> u64);

pub fn resolve(row: &Context, index: u64, value: u64) -> u64 {
    row.0(index, value)
}
