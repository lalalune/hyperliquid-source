// RE-011 #3922. Only the initialized fields on the text arm are named.
#![no_std]
use core::mem::{MaybeUninit, offset_of};

#[repr(C)]
pub struct TextFields {
    outer: u64,
    gap: MaybeUninit<u64>,
    kind: u8,
    opaque: [MaybeUninit<u8>; 7],
    capacity: usize,
    data: *mut u8,
    length: usize,
}

#[no_mangle]
pub static FIELDS: [usize; 7] = [
    offset_of!(TextFields, outer), 0x8000_0000_0000_0002,
    offset_of!(TextFields, kind), 0x1e,
    offset_of!(TextFields, capacity), offset_of!(TextFields, data),
    offset_of!(TextFields, length),
];

#[repr(u8)]
pub enum Reason { Length, Prefix, Version }

#[no_mangle]
pub fn message(reason: Reason) -> &'static str {
    match reason {
        Reason::Length => "Eip7702 is not 23 bytes long",
        Reason::Prefix => "Bytecode is not starting with 0xEF01",
        Reason::Version => "Unsupported Eip7702 version.",
    }
}
