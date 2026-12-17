//! ABI projections for the priority call sites. Helpers only model call boundaries.
#![forbid(unsafe_code)]

#[derive(Debug)]
#[repr(u16)]
pub enum Error {
    Layout([u128; 6]) = 0,
    BadSize = 0x62,
    Cost = 0x6d,
    Empty(u32) = 0x196,
    Owned(String) = 0x3d,
    Nested(Vec<String>) = 0x40,
    Boxed(Box<dyn std::any::Any>) = 0xf0,
    Pair(String, String) = 0x100,
    Last = 0x1a1,
}
pub struct House(pub [u64; 162]);
// Separate type for the registry's copy of the error drop glue.
#[derive(Debug)]
#[repr(u16)]
#[allow(dead_code)]
pub enum Failure {
    Layout([u128; 6]) = 0,
    Message(String) = 0x3d,
    Nested(Vec<String>) = 0x40,
    Opaque(Box<dyn std::any::Any>) = 0xf0,
    NoDex = 0x156,
}
