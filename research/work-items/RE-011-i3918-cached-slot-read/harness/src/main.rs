//! Independently written driver: the published `CacheDB::storage` over a borrowed account store.
#![forbid(unsafe_code)]
use evmdb::Store;
use revm_database::{
    primitives::{Address, StorageKey, StorageValue, U256},
    CacheDB, Database, DbAccount,
};
use std::hint::black_box as keep;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Cache<'a> = CacheDB<&'a Store>;

#[inline(never)]
fn slot(db: &mut Cache, a: Address, k: U256) -> U256 {
    db.storage(a, k).unwrap()
}
#[inline(never)]
fn slots(db: &mut Cache, a: Address, k: U256) -> U256 {
    db.storage(a, k).unwrap() ^ db.storage(a, U256::ZERO).unwrap()
}
/// Other users of the two table lookups, so that they stay functions of their own.
#[inline(never)]
fn seen(db: &mut Cache, a: Address, b: Address) -> bool {
    db.basic(a).unwrap().is_some() | db.basic(b).unwrap().is_some()
}
#[inline(never)]
fn add(m: &mut DbAccount, k: StorageKey, v: StorageValue) {
    *m.storage.entry(k).or_default() += v;
}
#[inline(never)]
fn first(m: &mut DbAccount, k: StorageKey, v: StorageValue) -> StorageValue {
    *m.storage.entry(k).or_insert(v)
}
#[inline(never)]
fn put(m: &mut DbAccount, k: StorageKey, v: StorageValue) -> bool {
    m.storage.insert(k, v).is_some() | m.storage.insert(v, k).is_none()
}
fn main() {
    keep(put as fn(&mut DbAccount, StorageKey, StorageValue) -> bool);
    keep(seen as fn(&mut Cache, Address, Address) -> bool);
    keep(add as fn(&mut DbAccount, StorageKey, StorageValue));
    keep(first as fn(&mut DbAccount, StorageKey, StorageValue) -> StorageValue);
    keep(slot as fn(&mut Cache, Address, U256) -> U256);
    keep(slots as fn(&mut Cache, Address, U256) -> U256);
}
