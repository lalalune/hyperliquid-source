//! Order cursor run of node #115: 0x22e81c0.
//!
//! Independently written. Offsets, sizes, the order of the calls and the owner of each value come from the target; names are
//! descriptive. The helper, the commit and the closure's callee are stand-ins that only model interfaces.
#![allow(dead_code)]
use std::hint::black_box;

mod jem;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

/// 0x70-byte, 16-aligned error enum with a u16 tag; Ok of Result<(), Error> is the niche 0x1a2. The variants only
/// give it that size, alignment and a drop glue that can unwind.
#[repr(u16)]
pub enum Error {
    Pad([u64; 13]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    Wide(u128) = 4,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    S3(String) = 0x100,
    Missing = 0x10a,
    E0(String, Vec<String>) = 0x110,
    E1(String, Vec<String>) = 0x111,
    E2(String, Vec<String>) = 0x112,
    E3(String, Vec<String>) = 0x113,
    E4(String, Vec<String>) = 0x114,
    E5(String, Vec<String>) = 0x115,
    E6(String, Vec<String>) = 0x116,
    E7(String, Vec<String>) = 0x117,
    E8(String, Vec<String>) = 0x118,
    E9(String, Vec<String>) = 0x119,
    E10(String, Vec<String>) = 0x11a,
    E11(String, Vec<String>) = 0x11b,
    B2(Box<dyn core::any::Any>, String) = 0x130,
    V2(Vec<Vec<String>>) = 0x131,
    Last = 0x1a1,
}

/// 0x2c8-byte event; only its size and its drop matter here.
pub struct Event {
    pub text: String,
    pub extra: Option<Box<dyn core::any::Any>>,
    pub rest: [u64; (0x2c8 - 0x28) / 8],
}

pub type Levels = [u64; 8];
pub type Base = [u64; 16];
pub type Words = [u64; 4];
pub type User = [u8; 20];

#[repr(C)]
pub struct Exchange {
    pub base: Base,
    /// +0x80
    pub levels: Levels,
    pub pad0: [u8; 0x39d0 - 0xc0],
    /// +0x39d0
    pub time: u64,
    pub pad1: [u8; 0x3ad8 - 0x39d8],
    /// +0x3ad8
    pub context: Words,
    pub pad2: [u8; 0x3ce8 - 0x3af8],
    /// +0x3ce8
    pub books: Words,
}

pub enum Kind {
    Named { first: Option<String>, value: u64, second: Option<String> },
    Plain,
}

/// 0x58 bytes.
pub struct Action {
    pub kind: Kind,
    /// +0x38
    pub asset: u64,
    pub rest: [u64; 3],
}

unsafe extern "Rust" {
    /// Declared only: the level lookup of another crate (0x3c11570, called through the GOT).
    safe fn lookup<'a>(levels: &'a Levels, asset: u64, context: &Words) -> &'a u64;
}

/// Stand-in for 0x2d36860, which runs a closure on the books.
#[inline(never)]
pub fn with_books<R>(books: &Words, run: impl FnOnce(&Words) -> R) -> R {
    black_box(books);
    if black_box(0u8) == 99 {
        panic!()
    }
    run(books)
}

/// Stand-in for 0x241a3c0.
#[inline(never)]
pub fn commit(events: Vec<Event>, exchange: &mut Exchange) {
    black_box((events, exchange));
    if black_box(0u8) == 99 {
        panic!()
    }
}

/// Stand-in for the closure's callee.
#[inline(never)]
pub fn apply<T>(arguments: T) -> Result<(), Error> {
    black_box(arguments);
    black_box(Ok(()))
}

/// Look the level up, run the action on the books while it collects events, commit the events, return the result.
#[inline(never)]
pub fn run_cursor(user: &User, action: Action, exchange: &mut Exchange) -> Result<(), Error> {
    let level = lookup(&exchange.levels, action.asset, &exchange.context);
    let mut events = Vec::new();
    let result = with_books(&exchange.books, {
        let user = *user;
        let out = &mut events;
        let (levels, base, time) = (&exchange.levels, &exchange.base, exchange.time);
        move |_books| apply((user, action, level, levels, base, &mut *out, time))
    });
    commit(events, exchange);
    result
}

// Further owners of the error, which keep its drop out of line as in the node.
pub fn drop_error(error: Error) {
    drop(error)
}
pub fn drop_errors(errors: Vec<Error>) {
    drop(errors)
}
pub fn drop_option(error: Option<Error>) {
    drop(error)
}
pub fn drop_pair(error: (Error, String)) {
    drop(error)
}
pub fn drop_box(error: Box<Error>) {
    drop(error)
}

fn main() {
    black_box(run_cursor as fn(&User, Action, &mut Exchange) -> Result<(), Error>);
    black_box((drop_error as fn(_), drop_errors as fn(_), drop_option as fn(_), drop_pair as fn(_), drop_box as fn(_)));
}
