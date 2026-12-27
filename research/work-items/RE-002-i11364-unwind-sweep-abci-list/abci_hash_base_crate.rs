//! Zero-dependency clean-room base stubs for node #115 Exchange::abci_hash triplet (3 x 2,491 B = 7,473 B).
use std::fmt;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct NaiveDateTime {
    pub a: u32,
    pub b: u32,
    pub c: u32,
}

#[inline(never)]
pub fn current_wall_time() -> NaiveDateTime {
    if black_box(false) {
        panic!("time");
    }
    black_box(NaiveDateTime { a: 0, b: 0, c: 0 })
}

#[inline(never)]
pub fn log_formatted(args: fmt::Arguments<'_>) {
    black_box(args);
    if black_box(false) {
        panic!("log");
    }
}

pub struct SlotInner(pub String);
impl Drop for SlotInner {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!("si");
        }
    }
}

pub enum Slot {
    Val(SlotInner),
    A,
    B,
}

pub struct BigState {
    pub s: String,
    pub pad: [u8; 0x780],
}
impl Drop for BigState {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!("bs");
        }
    }
}

pub enum Hasher {
    Vec(Vec<Slot>),
    Boxed(Box<BigState>),
}

/// One row of the reduction, 48 bytes. Its drop can unwind, as the exception table of the drop at 0x26b34f0 shows.
pub struct Row(pub String, pub String);
impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!("row");
        }
    }
}

pub enum HashRes {
    Hash([u8; 32]),
    Parts(Vec<Row>),
}

#[inline(never)]
pub fn combine_hashes(v: Hasher) -> HashRes {
    black_box(v);
    if black_box(false) {
        panic!("comb");
    }
    HashRes::Hash([0u8; 32])
}
