//! EVM state database Table::get readers (U256 slot, Account, Bytecode) compared with node 115.
//! Static analysis only: this binary links with RocksDB symbols unresolved and is never run.
//! Build devices, not claims about the node's source: codegen-units 1 puts DB::get_pinned in the same unit as the
//! readers (the node promotes &DB to the inner handle); key() is inline(never) and address-taken so it stays an
//! out-of-line call with an unpromoted &self, as in the node; cat_* give <[Vec<u8>]>::concat extra callers so the
//! readers call it out of line, as the node does (0x3d9e820).
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use alloy_primitives::{Address, B256, U256};
use serde::{de::DeserializeOwned, Deserialize};
use std::{hint::black_box, marker::PhantomData, sync::Arc};

pub enum DbError { A(String), B(String), C(String), Rocks(rocksdb::Error), Decode(String) }
impl From<rocksdb::Error> for DbError { fn from(e: rocksdb::Error) -> Self { DbError::Rocks(e) } }

pub trait Key: Sized { fn to_bytes(&self) -> Vec<u8>; fn from_bytes(b: &[u8]) -> Option<Self>; }
impl Key for B256 { fn to_bytes(&self) -> Vec<u8> { self.to_vec() } fn from_bytes(b: &[u8]) -> Option<Self> { b.try_into().ok() } }
impl Key for Address { fn to_bytes(&self) -> Vec<u8> { self.to_vec() } fn from_bytes(b: &[u8]) -> Option<Self> { b.try_into().ok() } }
pub struct SlotKey { pub slot: U256, pub address: Address }
impl Key for SlotKey { fn to_bytes(&self) -> Vec<u8> {
    let slot = self.slot.to_be_bytes::<32>();
    let mut out = [0u8; 52];
    out[..20].copy_from_slice(self.address.as_slice());
    out[20..].copy_from_slice(&slot);
    out.to_vec()
}
fn from_bytes(b: &[u8]) -> Option<Self> {
    if b.len() != 52 { return None; }
    Some(SlotKey { address: Address::from_slice(&b[..20]), slot: U256::from_be_slice(&b[20..]) })
} }

#[derive(Deserialize)]
pub struct Account { pub balance: U256, pub nonce: u64, pub code_hash: B256 }
pub type Code = revm_bytecode::Bytecode;

pub struct Db { pub rocks: rocksdb::DB }
impl Db {
    pub fn get(&self, key: Vec<u8>) -> Result<Option<rocksdb::DBPinnableSlice<'_>>, rocksdb::Error> { self.rocks.get_pinned(key) }
    pub fn write(&self, b: rocksdb::WriteBatch) -> Result<(), rocksdb::Error> { self.rocks.write(b) }
}
pub struct Table<K, V> { pub prefix: Vec<u8>, pub db: Arc<Db>, pub p: PhantomData<(K, V)> }

#[inline]
fn from_rmp<V: DeserializeOwned>(b: &[u8]) -> Result<V, rmp_serde::decode::Error> {
    let mut de = rmp_serde::Deserializer::from_read_ref(b);
    de.set_max_depth(32);
    V::deserialize(&mut de)
}
pub fn decode<V: DeserializeOwned>(b: &[u8]) -> Result<V, DbError> {
    from_rmp(b).map_err(|e| DbError::Decode(format!("{}: {}", e, base64::encode(b))))
}
impl<K: Key, V> Table<K, V> {
    #[inline(never)]
    pub fn key(&self, k: &K) -> Vec<u8> { [self.prefix.clone(), k.to_bytes()].concat() }
    #[inline]
    pub fn full_key(&self, k: &K) -> Vec<u8> { [self.key(k), Vec::new()].concat() }
}
impl<K: Key, V: DeserializeOwned> Table<K, V> {
    pub fn scan(&self, sub: &[u8]) -> (Result<(), DbError>, Vec<(K, Result<V, DbError>)>) {
        let prefix = [self.prefix.as_slice(), sub].concat();
        let mut rows = Vec::new();
        let mut it = self.db.rocks.raw_iterator();
        it.seek(&prefix);
        while it.valid() {
            let Some(key) = it.key() else { break };
            if !key.starts_with(&prefix) { break; }
            if let Some(k) = key.get(self.prefix.len()..).and_then(K::from_bytes) {
                if let Some(v) = it.value() { rows.push((k, decode(v))); }
            }
            it.next();
        }
        (it.status().map_err(DbError::Rocks), rows)
    }
    pub fn delete(&self, k: &K) {
        let mut b = rocksdb::WriteBatch::default();
        b.delete(self.full_key(k));
        if !b.is_empty() { let _ = self.db.write(b); }
    }
    pub fn get(&self, k: &K) -> Result<Option<V>, DbError> {
        match self.db.get(self.full_key(k)).map_err(DbError::Rocks)? { None => Ok(None), Some(v) => decode(&v).map(Some) }
    }
}
pub mod history {
    use super::{Key, Table};
    pub fn suffixes<K: Key, V>(t: &Table<K, V>, k: &K) -> Vec<Vec<u8>> {
        let mut it = t.db.rocks.raw_iterator();
        it.seek(t.full_key(k));
        let prefix = t.key(k);
        let mut out = Vec::new();
        while let Some(key) = it.key() {
            if !key.starts_with(&prefix) { break; }
            out.push(key[prefix.len()..].to_vec());
            it.next();
        }
        out
    }
}
fn pin<K: Key, V: DeserializeOwned>(t: &Table<K, V>, k: &K) {
    let g: fn(&Table<K, V>, &K) -> Result<Option<V>, DbError> = Table::get; let _ = black_box(black_box(g)(t, k));
    let r: fn(&Table<K, V>, &[u8]) -> (Result<(), DbError>, Vec<(K, Result<V, DbError>)>) = Table::scan; black_box(black_box(r)(t, &[]));
    let y: fn(&Table<K, V>, &K) -> Vec<Vec<u8>> = history::suffixes; black_box(black_box(y)(t, k));
    let h: fn(&Table<K, V>, &K) -> Vec<u8> = Table::key; black_box(black_box(h)(t, k));
    let x: fn(&Table<K, V>, &K) = Table::delete; black_box(x)(t, k);
}

pub fn cat_a(v: &[Vec<u8>]) -> Vec<u8> { v.concat() }
pub fn cat_b(a: Vec<u8>, b: Vec<u8>) -> Vec<u8> { [a, b].concat() }
pub fn cat_c(a: Vec<u8>, b: Vec<u8>, c: Vec<u8>) -> Vec<u8> { [a, b, c].concat() }
pub fn cat_d(a: &[u8]) -> Vec<u8> { [a.to_vec(), vec![0u8; 8]].concat() }
fn main() {
    black_box(cat_a(black_box(&[vec![1u8], vec![2u8]])));
    black_box(cat_b(black_box(vec![1u8]), black_box(vec![2u8])));
    black_box(cat_c(black_box(vec![1u8]), black_box(vec![2u8]), black_box(vec![3u8])));
    black_box(cat_d(black_box(&[1u8])));
    let io: Box<dyn std::error::Error> = Box::new(std::io::Error::last_os_error()); black_box(&io); drop(io);
    let db = Arc::new(Db { rocks: rocksdb::DB::open_default("x").unwrap() });
    pin(&Table::<Address, Account> { prefix: vec![1], db: db.clone(), p: PhantomData }, &Address::ZERO);
    pin(&Table::<B256, Code> { prefix: vec![1], db: db.clone(), p: PhantomData }, &B256::ZERO);
    pin(&Table::<SlotKey, U256> { prefix: vec![1], db, p: PhantomData }, &SlotKey { slot: U256::ZERO, address: Address::ZERO });
}
