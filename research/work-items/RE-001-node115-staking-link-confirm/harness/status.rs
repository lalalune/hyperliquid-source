// SPDX-License-Identifier: MIT
/// Result of an action, 0x70 bytes with the tag in the first two. Only the tag 0x16f and the size are read here.
#[repr(u16)]
pub enum Status {
    Wide([u128; 6]) = 0,
    Invalid(String) = 0x16f,
    Last = 0x1a1,
}
const _: () = assert!(std::mem::size_of::<Result<(), Status>>() == 0x70);
