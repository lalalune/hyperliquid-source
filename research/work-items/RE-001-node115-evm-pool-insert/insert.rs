#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use chrono::NaiveDateTime as Time;
use std::cmp::Reverse;
use alt_evm_decode::TransactionSigned as Tx;
#[inline]
fn nonce(tx: &Tx) -> u64 {
    match tx {
        Tx::Legacy(v) => v.tx.nonce,
        Tx::Eip2930(v) => v.tx.nonce,
        Tx::Eip1559(v) => v.tx.nonce,
        Tx::Eip4844(v) => v.tx.nonce,
        Tx::Eip7702(v) => v.tx.nonce,
    }
}
#[inline]
fn fee(tx: &Tx) -> u128 {
    match tx {
        Tx::Legacy(v) => v.tx.gas_price,
        Tx::Eip2930(v) => v.tx.gas_price,
        Tx::Eip1559(v) => v.tx.max_fee_per_gas,
        Tx::Eip4844(v) => v.tx.max_fee_per_gas,
        Tx::Eip7702(v) => v.tx.max_fee_per_gas,
    }
}
#[repr(C)]
pub struct Item(Time, Tx);
#[inline(never)]
fn keep(now: &Time, then: Time) -> bool {
    support::add_seconds(&then, 86400.) > *now
}
#[repr(C)]
pub struct Pool {
    rows: l1_map::L1Map<[u8; 20], Vec<Item>>,
    count: usize,
}
#[unsafe(no_mangle)]
pub fn add(pool: &mut Pool, now: &Time, owner: [u8; 20], tx: Tx, trim: bool) -> bool {
    if trim {
        let mut n = 0usize;
        pool.rows
            .entry(owner)
            .or_insert_with(Vec::new)
            .retain_mut(|item| {
                let ok = keep(now, item.0);
                if !ok {
                    n = n.saturating_add(1)
                }
                ok
            });
        pool.count = pool.count.saturating_sub(n);
    }
    let items = pool.rows.entry(owner).or_insert_with(Vec::new);
    items.push(Item(*now, tx));
    pool.count = pool.count.saturating_add(1);
    if trim {
        let prev = items.len();
        items.sort_by_key(|i| (nonce(&i.1), Reverse(fee(&i.1))));
        items.dedup_by_key(|i| nonce(&i.1));
        while items.len() > 8 {
            items.pop();
        }
        let removed = prev.saturating_sub(items.len());
        pool.count = pool.count.saturating_sub(removed);
    }
    pool.count >= 10000
}
const _: () = {
    assert!(size_of::<Item>() == 352);
    assert!(std::mem::offset_of!(Item, 1) == 16);
    assert!(size_of::<Time>() == 12);
    assert!(size_of::<Pool>() == 40);
};
