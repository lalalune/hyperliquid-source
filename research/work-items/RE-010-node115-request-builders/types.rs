//! Layouts. Offsets and sizes are read from the code; names are chosen here.
use std::any::Any;

pub type User = [u8; 20];
pub type Check = Result<(), Error>;
pub type Reply = Result<Resp, Error>;

/// 112 bytes. The owning variants only keep the drop function out of line.
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Small(u16, u32) = 1,
    One(String) = 2,
    Two(String, String) = 3,
    Boxed(Box<dyn Any>) = 0x3d,
    List(Vec<String>) = 0x40,
    Numbers(Vec<u64>, String) = 0x50,
    BoxedToo(Box<dyn Any>) = 0xf0,
    Index = 0xfa,
    Text(String) = 0x101,
    Amount(u64) = 0x154,
    Book = 0x156,
    Long = 0x158,
    Last = 0x1a1,
}
#[repr(u8)]
pub enum Resp {
    Wide([u128; 7]) = 0,
    Done = 0xe,
}

#[repr(C)]
pub struct Registry { head: [u64; 5], pub count: usize }
pub struct Book([u64; 0x510 / 8]);

/// One field before `books` is longer in the recording router's state.
const LONGER: usize = if cfg!(recording) { 0xb70 } else { 0 };
#[repr(C)]
pub struct State {
    p0: [u8; 0x90],
    pub registry: Registry,
    p1: [u8; 0x7c0 - 0xc0 + LONGER],
    pub books: Vec<Book>,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, registry) + at!(Registry, count) == 0xb8 && at!(State, books) == 0x7c0 + LONGER);
    assert!(size_of::<Error>() == 0x70 && size_of::<Order>() == 0xb8 && size_of::<Rename>() == 0x20);
};

/// What the shared submit function takes. The declaration order sets the copy order.
pub struct Order { pub flag: Option<User>, pub user: User, pub sides: Sides, pub extra: Extra }
pub struct Sides { pub a: Option<usize>, pub b: Option<usize>, pub index: usize, pub amount: u64 }
pub enum Extra { None, Some([u64; 10]) }
pub struct Rename { pub id: Option<u64>, pub index: usize, pub kind: Kind }
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Kind { A, B, C }

#[repr(C)]
pub struct NumberRequest {
    pub a: Option<usize>, pub b: Option<usize>, pub index: usize, pub amount: u64, pub user: User, pub flag: Option<User>,
}
#[repr(C)]
pub struct TextRequest { pub texts: [String; 6], rest: [u64; 4], pub number: u64 }
pub struct Texts<'a>(pub [&'a String; 6]);
#[repr(C)]
pub struct NameRequest { pub name: Option<String>, pub index: usize, pub kind: Kind }
