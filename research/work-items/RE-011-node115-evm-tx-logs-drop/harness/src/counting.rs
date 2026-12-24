//! Executes the drop of every variant and reports allocations made, freed and still live.
use crate::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};

struct Counting;
static BYTES: AtomicI64 = AtomicI64::new(0);
static FREES: AtomicU64 = AtomicU64::new(0);
#[global_allocator]
static GLOBAL: Counting = Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        BYTES.fetch_add(layout.size() as i64, Relaxed);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        BYTES.fetch_sub(layout.size() as i64, Relaxed);
        FREES.fetch_add(1, Relaxed);
        System.dealloc(ptr, layout)
    }
}

// Shared, so dropping it frees nothing until the last owner goes.
fn input() -> Bytes {
    Bytes::from(vec![7u8; 33])
}
fn access(n: usize) -> AccessList {
    (0..n).map(|i| AccessListItem { address: Address::ZERO, storage_keys: vec![B256::ZERO; i] }).collect()
}
fn transaction(kind: usize, n: usize) -> TransactionWire {
    let (chain_id, nonce, gas_limit, value) = (1, 2, 3, U256::ZERO);
    let (max_fee_per_gas, max_priority_fee_per_gas) = (4, 5);
    let (to, call) = (Address::ZERO, TxKind::Call(Address::ZERO));
    let (access_list, input) = (access(n), input());
    match kind {
        0 => TransactionWire::Legacy(TxLegacyWire { chain_id: None, nonce, gas_price: 4, gas_limit, to: TxKind::Create, value, input }),
        1 => TransactionWire::Eip2930(TxEip2930Wire { chain_id, nonce, gas_price: 4, gas_limit, to: call, value, access_list, input }),
        2 => TransactionWire::Eip1559(TxEip1559Wire { chain_id, nonce, gas_limit, max_fee_per_gas, max_priority_fee_per_gas, to: call, value, access_list, input }),
        3 => TransactionWire::Eip4844(TxEip4844Wire { chain_id, nonce, gas_limit, max_fee_per_gas, max_priority_fee_per_gas, to, value, access_list, blob_versioned_hashes: vec![B256::ZERO; n], max_fee_per_blob_gas: 6, input }),
        _ => {
            let row = || AuthorizationWire { chain_id: value, address: to, nonce, y_parity: 1, r: value, s: value };
            let authorization_list = (0..n).map(|_| row()).collect();
            TransactionWire::Eip7702(TxEip7702 { chain_id, nonce, gas_limit, max_fee_per_gas, max_priority_fee_per_gas, to, value, access_list, authorization_list, input })
        }
    }
}

pub fn check() {
    let drop_value = black_box(drop_value as fn(TxLogs));
    let mut lines = Vec::with_capacity(64);
    for kind in 0..5 {
        for n in [0, 1, 3] {
            for logs in [None, Some(0), Some(2)] {
                let before = BYTES.load(Relaxed);
                let rows = logs.map(|count| {
                    (0..count).map(|_| Log::new_unchecked(Address::ZERO, vec![B256::ZERO; 2], input())).collect()
                });
                let value = TxLogs { tx: transaction(kind, n), logs: rows };
                let frees = FREES.load(Relaxed);
                drop_value(value);
                let freed = FREES.load(Relaxed) - frees;
                lines.push((kind, n, logs, freed, BYTES.load(Relaxed) - before));
            }
        }
    }
    for (kind, n, logs, freed, live) in lines {
        println!("{kind} {n} {} {freed} {live}", logs.map_or(-1, |count: i32| count));
    }
}
