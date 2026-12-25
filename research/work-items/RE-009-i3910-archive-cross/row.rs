// ThinLTO input with all three specializations. No entry point is executed.
use crate::evm::BlockAndReceipts as Block;
use chrono::{DateTime, Utc};
use codec::Codec;
use rocksdb::WriteBatch;
use std::{collections::btree_map::Entry, time::Instant};
use table::*;
use tracker::*;
#[inline]
fn utc_now() -> DateTime<Utc> {
    Utc::now()
}

use base::records::Writer;
use serde::{Serialize, Serializer};
use std::marker::PhantomData;

pub enum Log<K, V> {
    Off,
    On(Writer),
    Other(PhantomData<(K, V)>),
}
#[repr(C)]
pub struct Logged<'a, K, L, V> {
    pub key: K,
    pub at: L,
    pub value: &'a V,
}
#[repr(C)]
pub struct Tracked<K, L, V> {
    pub cache: Cache<K, L>,
    pub table: Table<K, L>,
    pub log: Log<(K, L), V>,
}

// Match the hexadecimal key projection in the independently studied journal.
pub trait JournalKey: Part {
    type Output: Serialize;
    fn journal(self) -> Self::Output;
}
impl JournalKey for () {
    type Output = ();
    fn journal(self) {}
}
pub struct JournalHash([u8; 32]);
impl Serialize for JournalHash {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut hex = const_hex::Buffer::<32, true>::new();
        s.serialize_str(hex.format(&self.0))
    }
}
impl JournalKey for [u8; 32] {
    type Output = JournalHash;
    fn journal(self) -> Self::Output {
        JournalHash(self)
    }
}
#[inline(always)]
fn record<K: JournalKey, L: Part + Serialize, V: Serialize>(
    log: &mut Writer,
    at: DateTime<Utc>,
    row: &Logged<K, L, V>,
) {
    log.write(at.naive_utc(), &(row.key.journal(), row.at, row.value));
}
#[no_mangle]
pub fn line_block(
    log: &mut base::records::Liner,
    time: &chrono::NaiveDateTime,
    row: &((), u64, &Block),
) {
    base::records::put(log, time, row)
}
#[no_mangle]
pub fn line_tx(
    log: &mut base::records::Liner,
    time: &chrono::NaiveDateTime,
    row: &(JournalHash, (), &Place),
) {
    base::records::put(log, time, row)
}
#[no_mangle]
pub fn line_height(
    log: &mut base::records::Liner,
    time: &chrono::NaiveDateTime,
    row: &(JournalHash, (), &u64),
) {
    base::records::put(log, time, row)
}
// The common row loop is imported from the sibling block-store packet.
include!("put.rs");

pub type Archive = Tracked<(), u64, Block>;
const _: () = {
    assert!(std::mem::size_of::<Archive>() == 248);
    assert!(std::mem::offset_of!(Archive, table) == 32);
    assert!(std::mem::offset_of!(Archive, log) == 72);
    assert!(std::mem::size_of::<Rows<u64>>() == 32);
};
#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    pub block_number: u64,
    pub index: u64,
}
type Hash = [u8; 32];
type One<'a, K, L, V> = std::iter::Once<(K, L, &'a V)>;
#[inline(never)]
pub fn put_height(t: &mut Tracked<Hash, (), u64>, r: One<Hash, (), u64>) {
    t.put(r)
}
#[inline(never)]
pub fn put_place(t: &mut Tracked<Hash, (), Place>, r: One<Hash, (), Place>) {
    t.put(r)
}
#[inline(never)]
pub fn put_block(t: &mut Archive, b: Block) {
    t.put(std::iter::once(((), b.height(), &b)))
}

#[no_mangle]
pub fn more_block<'a>(
    e: Entry<'a, (), Rows<u64>>,
    t: &Table<(), u64>,
    k: &(),
) -> &'a mut Rows<u64> {
    entry(e, t, k)
}
#[no_mangle]
pub fn keep_drop() -> unsafe fn(*mut Block) {
    std::ptr::drop_in_place::<Block>
}
#[no_mangle]
pub fn keep_write() -> fn(&rocksdb::DB, rocksdb::WriteBatch) -> Result<(), rocksdb::Error> {
    rocksdb::DB::write
}
#[no_mangle]
pub fn keep_concat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
#[no_mangle]
pub fn io_a(r: Result<u64, std::io::Error>) -> u64 {
    r.unwrap_or(7)
}
#[no_mangle]
pub fn io_b(r: std::io::Error, q: std::io::Error) -> bool {
    let a = r.raw_os_error();
    drop(r);
    let b = q.raw_os_error();
    drop(q);
    a == b
}

#[no_mangle]
pub fn again<'a>(e: Entry<'a, (), Rows<u64>>, t: &Table<(), u64>, k: &()) -> &'a mut Rows<u64> {
    entry(e, t, k)
}
#[no_mangle]
pub fn first(t: &Table<(), u64>) -> bool {
    let mut it = t.db.raw_iterator();
    it.seek_to_first();
    it.valid()
}
#[no_mangle]
pub fn more_hash<'a>(
    e: Entry<'a, Hash, Rows<()>>,
    t: &Table<Hash, ()>,
    k: &Hash,
) -> &'a mut Rows<()> {
    entry(e, t, k)
}
