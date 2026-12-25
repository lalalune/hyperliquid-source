//! Funding distribution record flattening of node #115 0x44770f0 (call 0x4477457 -> 0x3d6fbe0).
//!
//! Types follow src/node115-funding-settlement-user (Record, Largest, Settlement, Timestamp).
//! Settlement carries repr(C): #115 keeps the declared field order (records +0x00, total_payment
//! +0x18, Option<Largest> tag +0x20), while default Rust layout puts the Option first. Which source
//! construct gave #115 that order is not established; repr(C) is the device used here.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use core::num::NonZeroU32;

pub type Address = [u8; 20];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    pub date_word: NonZeroU32,
    pub seconds: u32,
    pub nanos: u32,
}

#[derive(Clone, Debug)]
pub struct Record {
    pub asset: u64,
    pub payment: i64,
    pub size: i64,
    pub rate: f64,
    pub notional: i64,
    pub user: Address,
    pub time: Timestamp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Largest {
    pub asset: u64,
    pub absolute_notional: u64,
    pub user: Address,
}

#[derive(Clone, Debug)]
#[repr(C)]
pub struct Settlement {
    pub records: Vec<Record>,
    pub total_payment: i64,
    pub largest: Option<Largest>,
}

/// The per-user settlements of one distribution, flattened into one record vector.
#[inline(never)]
pub fn flatten(settlements: Vec<Settlement>) -> Vec<Record> {
    settlements.into_iter().flat_map(|s| s.records).collect()
}

fn main() {
    let settlements: Vec<Settlement> = std::hint::black_box(Vec::new());
    let records = flatten(settlements);
    println!("{}", std::hint::black_box(&records).len());
}
