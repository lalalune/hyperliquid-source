//! Handler that applies a copy of the request to a tracker and then settles it when it is due.
#![allow(dead_code, improper_ctypes)]
mod types;
use std::hint::black_box as b;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Reply = Result<Resp, Error>;
#[repr(u8)]
pub enum Resp {
    Rows(Vec<Check>) = 0,
    Wide([u128; 7]) = 1,
    Done = 0xe,
}
pub type Tracker = [u64; 64];
#[repr(C)]
pub struct State {
    p0: [u8; 0xb9a + LONGER],
    pub mode: u8,
    p1: [u8; 0xf5],
    pub book: [u64; 64],
    p2: [u8; 0x3078],
    pub tracker: Tracker,
}
#[derive(Clone)]
#[repr(C)]
pub struct Vote {
    pub rows: Map<[u64; 4], [u64; 9]>,
    pub a: u64,
    pub b: u64,
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(State, mode) == 0xb9a + LONGER && at!(State, book) == 0xc90 + LONGER);
    assert!(at!(State, tracker) == 0x3f08 + LONGER && at!(Vote, a) == 0x20 && size_of::<Vote>() == 0x30);
};

unsafe extern "Rust" {
    fn apply(tracker: &mut Tracker, mode: u8, v: Vote) -> Check;
    fn due(tracker: &mut Tracker) -> Option<u64>;
}
/// Stand-in for a callee outside this comparison.
#[inline(never)]
pub fn settle(book: &mut [u64; 64]) -> Check {
    b(book);
    b(Ok(()))
}

pub fn vote(v: &Vote, _caller: &User, s: &mut State) -> Reply {
    let mode = s.mode;
    unsafe { apply(&mut s.tracker, mode, v.clone()) }?;
    if unsafe { due(&mut s.tracker) }.is_some() {
        // A failure here does not fail the request.
        if let Err(e) = settle(&mut s.book) {
            drop(e);
        }
    }
    Ok(Resp::Done)
}

// Other users of the clone and drop code, so that both stay out of line.
#[inline(never)]
fn clone_one(v: &Vote) -> Vote { v.clone() }
#[inline(never)]
fn clone_rows(v: &Vec<Map<[u64; 4], [u64; 9]>>) -> Vec<Map<[u64; 4], [u64; 9]>> { v.clone() }
#[inline(never)]
fn release(v: Error) { drop(v) }
#[inline(never)]
fn release_all(v: Vec<Error>) { drop(v) }
#[inline(never)]
fn release_two(v: (Error, Error)) { drop(v) }

fn main() {
    b((vote as *const (), clone_one as *const (), clone_rows as *const ()));
    b((release as *const (), release_all as *const (), release_two as *const ()));
}
