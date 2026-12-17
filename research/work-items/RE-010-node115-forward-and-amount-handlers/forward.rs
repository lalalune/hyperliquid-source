//! Handler that passes a clone of the request on and replies with the callee's result.
#![allow(dead_code)]
mod types;
use std::hint::black_box as b;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
#[repr(C)]
pub struct Named {
    name: String,
    flag: u8,
}
#[derive(Clone)]
#[repr(C)]
pub struct Change {
    first: Option<Named>,
    second: Option<String>,
}
#[derive(Clone)]
#[repr(C)]
pub struct Request {
    change: Option<Change>,
    tail: [u8; 24],
}
pub struct State([u64; 8]);

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(Change, second) == 0x20 && at!(Request, tail) == 0x38 && size_of::<Request>() == 0x50);
    assert!(size_of::<Check>() == 112 && size_of::<Reply>() == 128);
};

/// Stand-in for a callee outside this comparison.
#[inline(never)]
pub fn inner(s: &mut State, caller: &User, mut v: Request) -> Check {
    b((s, caller, &mut v));
    b(Ok(()))
}

pub fn forward(v: &Request, caller: &User, s: &mut State) -> Reply {
    let result = inner(s, caller, v.clone());
    Ok(Resp::One(result))
}

fn main() {
    b(forward as *const ());
}
