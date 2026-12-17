//! Layout witnesses and opaque out-of-crate submission boundary.
#![allow(dead_code)]
#[derive(Clone, Copy)]
#[repr(C, align(4))]
pub struct User(pub [u8; 20]);
#[repr(u16)]
pub enum Error {
    Other([u128; 6]) = 0,
    Disabled = 0x10a,
    Last = 417,
}
#[repr(C, align(16))]
pub struct Kind(pub u64, pub u64);
#[derive(Clone, Copy)]
#[repr(C, align(4))]
pub struct Time(pub [u8; 12]);
pub struct Request {
    pub time: Time,
    pub mode: u8,
    pub from: User,
    pub to: User,
    pub amount: u64,
    pub kind: Kind,
}
const _: () = assert!(std::mem::offset_of!(Request, mode) == 0x4c);
#[inline(never)]
pub fn submit(book: &mut u64, request: &Request) -> Result<(), Error> {
    std::hint::black_box((book, request));
    std::hint::black_box(Ok(()))
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Request, kind) == 0);
    assert!(offset_of!(Request, amount) == 0x10);
    assert!(offset_of!(Request, time) == 0x18);
    assert!(offset_of!(Request, from) == 0x24);
    assert!(offset_of!(Request, to) == 0x38);
    assert!(size_of::<Request>() == 0x50);
    assert!(size_of::<Result<(), Error>>() == 0x70);
};
