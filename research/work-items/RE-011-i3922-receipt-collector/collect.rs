//! RE-011 #3922. Layout witnesses for the two receipt handlers. MIT.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::vec::IntoIter;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Log {
    topics: Vec<[u8; 32]>,
    data: bytes::Bytes,
    address: [u8; 20],
}

pub struct Receipt {
    logs: Vec<Log>,
    gas: u64,
    status: bool,
    kind: u8,
}

pub struct RpcReceipt {
    logs: Vec<Log>,
    gas: u64,
    status: bool,
    kind: u8,
}

const _: () = {
    assert!(size_of::<Log>() == 80);
    assert!(size_of::<Receipt>() == 40);
    assert!(size_of::<RpcReceipt>() == 40);
};

#[inline(never)]
fn receipts(iter: IntoIter<Receipt>) -> Vec<RpcReceipt> {
    iter.map(|r| RpcReceipt {
        logs: r.logs,
        gas: r.gas,
        status: r.status,
        kind: r.kind,
    })
    .collect()
}

#[inline(never)]
fn unchanged(iter: IntoIter<Receipt>) -> Vec<Receipt> {
    iter.map(|r| r).collect()
}

fn main() {
    std::hint::black_box(receipts as fn(_) -> _);
    std::hint::black_box(unchanged as fn(_) -> _);
}
