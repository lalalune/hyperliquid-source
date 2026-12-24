//! Row writes 0x57c49f0 and 0x57c5120 of node #115, with stand-ins for the functions they call.
use std::{collections::btree_map::Entry, time::Instant};
use table::{clock::{utc_now, Utc}, rocksdb::WriteBatch, *};

/// Row tracker, in a module (and so a codegen unit) of its own.
pub mod tracker {
    use std::collections::{btree_map::Entry, BTreeMap};
    use table::*;

    pub enum Rows<L> { Empty, First(L), Span { first: L, last: L, rows: u64 } }
    pub enum Cache<K, L> { Off, On(BTreeMap<K, Rows<L>>), Other(u64) }

    impl<K: Part + Ord, L: Part> Cache<K, L> {
        pub fn track<'a>(&'a mut self, t: &Table<K, L>, k: K) -> Option<&'a mut Rows<L>> {
            if let Cache::On(m) = self { Some(entry(m.entry(k), t, &k)) } else { None }
        }
    }
    pub fn entry<'a, K: Part + Ord, L: Part>(e: Entry<'a, K, Rows<L>>, t: &Table<K, L>, k: &K) -> &'a mut Rows<L> {
        e.or_insert_with(|| count(t, k))
    }
    /// Stand-in for the table scan.
    pub fn count<K: Part + Ord, L: Part>(t: &Table<K, L>, k: &K) -> Rows<L> {
        match peek(t, k) { None => Rows::Empty, Some(l) => Rows::First(l) }
    }
    #[inline(never)]
    pub fn peek<K: Part + Ord, L: Part>(t: &Table<K, L>, k: &K) -> Option<L> {
        let l = L::suffix(&t.table_prefix()).ok().flatten()?;
        (t.row_key(*k, l).len() as u64 > startup_word()).then_some(l).filter(|_| t.row_prefix(*k).len() > 3)
    }
}
use tracker::*;

pub enum Log<K, V> { Off, On(Vec<(Utc, K, V)>), Other }
#[repr(C)]
pub struct Logged<'a, K, L, V> { pub key: K, pub at: L, pub value: &'a V }
#[repr(C)]
pub struct Tracked<K, L, V> { pub cache: Cache<K, L>, pub table: Table<K, L>, pub log: Log<(K, L), V> }

/// Stand-ins for the write log.
#[inline(never)]
pub fn keep<K, V, R>(l: &mut Vec<(Utc, K, V)>, at: &Utc, row: &R) -> bool {
    l.len() > 9 && std::ptr::from_ref(at).addr() > std::ptr::from_ref(row).addr()
}
pub fn record<K: Part, L: Part, V: Clone>(log: &mut Vec<(Utc, (K, L), V)>, at: Utc, row: Logged<K, L, V>) {
    for _ in 0..3 {
        if keep(log, &at, &row) {
            log.push((at, (row.key, row.at), row.value.clone()));
            if keep(log, &at, &row) { log.truncate(9); }
        }
    }
}

include!("put.rs");

/// The row value, in a module of its own.
pub mod archive {
    #[derive(serde::Serialize, Clone)]
    #[serde(rename_all = "camelCase")]
    pub struct Place { pub block_number: u64, pub index: u64 }
    /// Stand-in for the value of the block store 0x5828a30, the third instance of this body.
    #[derive(serde::Serialize, Clone)]
    pub struct Block { pub parts: Vec<Place>, pub name: String, pub pad: Vec<u64>, pub height: u64 }
    #[no_mangle]
    pub fn drop_block(b: Block, c: Block) -> u64 { let n = b.height; drop(b); drop(c); n }
}
use archive::{Block, Place};

type Hash = [u8; 32];
type One<'a, K, L, V> = std::iter::Once<(K, L, &'a V)>;
#[no_mangle]
pub fn put_height(t: &mut Tracked<Hash, (), u64>, r: One<Hash, (), u64>) { t.put_split(r) }
#[no_mangle]
pub fn put_place(t: &mut Tracked<Hash, (), Place>, r: One<Hash, (), Place>) { t.put(r) }
#[no_mangle]
pub fn put_block(t: &mut Tracked<(), u64, Block>, b: Block) { t.put(std::iter::once(((), b.height, &b))) }

// Second users, so that the helpers stay functions of their own as in #115.
#[no_mangle]
pub fn io_a(r: Result<u64, std::io::Error>) -> u64 { r.unwrap_or(7) }
#[no_mangle]
pub fn io_b(r: std::io::Error, q: std::io::Error) -> bool {
    let a = r.raw_os_error();
    drop(r);
    let b = q.raw_os_error();
    drop(q);
    a == b
}
#[derive(serde::Serialize)]
pub struct Mixed { a: u8, b: u16, c: u32, d: u64 }
fn mixed(m: &Mixed) -> usize {
    use serde::Serialize;
    let mut o = Vec::new();
    let r = m.serialize(&mut rmp_serde::Serializer::new(&mut o)).is_ok();
    o.len() + r as usize
}
fn two<K: Part + Ord, L: Part, V: Clone>(t: &mut Tracked<K, L, V>, e: Entry<K, Rows<L>>, f: Entry<K, Rows<L>>, v: &V, l: L) -> usize {
    let k = *e.key();
    let _ = entry(e, &t.table, &k);
    let _ = entry(f, &t.table, &k);
    if let Log::On(g) = &mut t.log {
        record(g, utc_now(), Logged { key: k, at: l, value: v });
        record(g, utc_now(), Logged { key: k, at: l, value: v });
    }
    t.table.row_key(k, l).len() + t.table.row_prefix(k).len()
}
#[no_mangle]
pub fn more(t: &mut Tracked<Hash, (), u64>, e: Entry<Hash, Rows<()>>, v: &u64, f: Entry<Hash, Rows<()>>, m: &Mixed) -> usize { two(t, e, f, v, ()) + mixed(m) }
#[no_mangle]
pub fn more_place(t: &mut Tracked<Hash, (), Place>, e: Entry<Hash, Rows<()>>, v: &Place, f: Entry<Hash, Rows<()>>) -> usize { two(t, e, f, v, ()) }
#[no_mangle]
pub fn more_block(t: &mut Tracked<(), u64, Block>, e: Entry<(), Rows<u64>>, v: &Block, f: Entry<(), Rows<u64>>, l: u64) -> usize { two(t, e, f, v, l) }
#[no_mangle]
pub fn join(parts: &[Vec<u8>]) -> Vec<u8> { parts.concat() }
