//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
use chrono::NaiveDateTime;
use std::hint::black_box;
use std::marker::PhantomData;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Unit of the numbers. Only the fact that the type below is generic matters.
#[derive(Clone)]
pub struct Px;

/// Two numbers and the time of the last update (12 bytes), 32 bytes with padding. `Clone`, not `Copy`. The derived clone of a type that is not
/// generic is folded into one copy of the whole value by rustc; the clone of a generic one keeps its fields apart, as in the node.
#[derive(Clone)]
pub struct Average<T> {
    pub num: f64,
    pub denom: f64,
    pub last: NaiveDateTime,
    unit: PhantomData<T>,
}
const _: [(); 32] = [(); std::mem::size_of::<Average<Px>>()];

/// One row of 96 bytes: an array of three. Three named fields give other code.
pub type Row = [Average<Px>; 3];

fn main() {
    black_box(<Vec<Row> as Clone>::clone as fn(&_) -> _);
}
