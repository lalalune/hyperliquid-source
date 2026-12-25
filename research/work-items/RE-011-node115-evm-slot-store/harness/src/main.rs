//! Store one row of an EVM state table; the slot table's instance is node #115 FDE 0x3d49270.
//! Names and types are models. See ../../README.md for what is observed and what is inferred.
#![allow(dead_code)]
mod jem_shim;

use std::collections::BTreeMap;
use std::hint::black_box as b;
use std::io;
use Mode::*;
use Progress::*;

#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

type Uint = ruint::aliases::U256;

/// Per-key progress of a tracked table.
#[repr(u64)]
pub enum Progress {
    Empty,
    Fixed(u64),
    Counting(u64),
}

pub mod rocks {
    extern "C" {
        fn rocksdb_writebatch_create() -> *mut u8;
        fn rocksdb_writebatch_destroy(b: *mut u8);
        fn rocksdb_writebatch_put(b: *mut u8, k: *const u8, n: usize, v: *const u8, m: usize);
    }
    pub struct WriteBatch {
        inner: *mut u8,
    }
    impl Drop for WriteBatch {
        fn drop(&mut self) {
            unsafe { rocksdb_writebatch_destroy(self.inner) }
        }
    }
    impl Default for WriteBatch {
        fn default() -> Self {
            Self { inner: unsafe { rocksdb_writebatch_create() } }
        }
    }
    impl WriteBatch {
        pub fn put<K: AsRef<[u8]>, V: AsRef<[u8]>>(&mut self, k: K, v: V) {
            let (k, v) = (k.as_ref(), v.as_ref());
            unsafe { rocksdb_writebatch_put(self.inner, k.as_ptr(), k.len(), v.as_ptr(), v.len()) }
        }
    }
    pub struct Error {
        pub message: String,
    }
    extern "Rust" {
        fn ext_write(db: usize, b: WriteBatch) -> Result<(), Error>;
    }
    #[inline(never)]
    pub fn write(db: usize, b: WriteBatch) -> Result<(), Error> {
        unsafe { ext_write(db, b) }
    }
}
use rocks::WriteBatch;

#[repr(C)]
pub struct Table<K> {
    tracking: Tracking<K>,
    db: Db,
}
pub enum Tracking<K> {
    Off,
    On(BTreeMap<K, Progress>),
    Other,
}
#[repr(C)]
pub struct Owner {
    a: [usize; 8],
    raw: usize,
}
#[repr(C)]
pub struct Db {
    prefix: Vec<u8>,
    owner: &'static Owner,
    mode: Mode,
    records: Records,
}
pub enum Records {
    Off,
    Idle,
    On(Vec<u8>),
}
#[rustfmt::skip]
#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Mode {
    M0, M1, M2, M3, M4, M5, M6, M7, M8, M9, M10, M11, M12, M13, M14, M15, M16, M17, M18, M19, M20,
    M21, M22, M23, M24, M25, M26, M27, M28,
}
#[repr(C)]
pub struct Row<'a, K, V> {
    k: K,
    value: Option<&'a V>,
}
#[repr(C)]
pub struct Note<'a, K, V> {
    k: K,
    value: &'a V,
}
pub struct Account([u64; 9]);
pub struct Code([u64; 4]);
pub struct Word([u64; 4]);

/// The key of a storage slot has a module of its own.
pub mod slot {
    use super::Uint;
    /// The address is compared first; the word lies first in memory.
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Slot {
        pub address: [u8; 20],
        pub index: Uint,
    }
    impl Slot {
        /// Address, then the word in big-endian order: 52 bytes.
        #[inline]
        pub fn bytes(&self) -> Vec<u8> {
            let index = self.index.to_be_bytes::<32>();
            let mut out = Vec::with_capacity(52);
            out.extend_from_slice(&self.address);
            out.extend_from_slice(&index);
            out
        }
    }
}
use slot::Slot;

/// Shape of the MessagePack writer: only the error drop and the two entry points matter here.
pub mod rmp {
    use super::{io, Data};
    #[repr(C)]
    pub struct Serializer<'a> {
        pub wr: &'a mut Vec<u8>,
        pub depth: u16,
        pub human: bool,
        pub named: bool,
        pub bytes: u8,
    }
    pub enum WriteError {
        Marker(io::Error),
        Data(io::Error),
    }
    pub enum Error {
        Write(WriteError),
        UnknownLength,
        Model(&'static str),
        Depth,
        Syntax(String),
    }
    #[inline]
    pub fn to_vec<T: Data>(v: &T) -> Result<Vec<u8>, Error> {
        let mut o = Vec::new();
        v.ser(&mut Serializer { wr: &mut o, depth: 1024, human: false, named: false, bytes: 0 })?;
        Ok(o)
    }
    #[inline]
    pub fn to_vec_named<T: Data>(v: &T) -> Result<Vec<u8>, Error> {
        let mut o = Vec::new();
        v.ser(&mut Serializer { wr: &mut o, depth: 1024, human: false, named: true, bytes: 0 })?;
        Ok(o)
    }
}

pub trait Data: Sized {
    fn ser(&self, s: &mut rmp::Serializer) -> Result<(), rmp::Error>;
}
pub trait Key: Copy + Ord {
    /// A condition fixed per key type. Only its position is needed; the target holds no trace of it.
    const COUNTED: bool = true;
    type V: Data;
    fn encode(&self) -> Vec<u8>;
    fn load(db: &Db, k: &Self) -> Progress;
    #[inline]
    fn recs(db: &Db) -> &Records {
        &db.records
    }
    fn record(r: &Vec<u8>, at: Time, row: Note<'_, Self, Self::V>);
}
pub struct Time([usize; 3]);
extern "Rust" {
    fn ext_now() -> Time;
}

macro_rules! key {
    ($k:ty, $v:ty, $load:ident, $record:ident, $ser:ident, $encode:expr) => {
        extern "Rust" {
            fn $load(db: &Db, k: &$k) -> Progress;
            fn $record(r: &Vec<u8>, at: Time, row: Note<'_, $k, $v>);
            fn $ser(v: &$v, s: &mut rmp::Serializer) -> Result<(), rmp::Error>;
        }
        impl Data for $v {
            #[inline(never)]
            fn ser(&self, s: &mut rmp::Serializer) -> Result<(), rmp::Error> {
                unsafe { $ser(self, s) }
            }
        }
        impl Key for $k {
            type V = $v;
            #[inline]
            fn encode(&self) -> Vec<u8> {
                $encode(self)
            }
            #[inline(never)]
            fn load(db: &Db, k: &Self) -> Progress {
                unsafe { $load(db, k) }
            }
            #[inline(never)]
            fn record(r: &Vec<u8>, at: Time, row: Note<'_, Self, $v>) {
                unsafe { $record(r, at, row) }
            }
        }
    };
}
key!([u8; 20], Account, load_account, record_account, ser_account, |k: &[u8; 20]| k.to_vec());
key!([u8; 32], Code, load_code, record_code, ser_code, |k: &[u8; 32]| k.to_vec());
key!(Slot, Word, load_slot, record_slot, ser_slot, |k: &Slot| k.bytes());

#[inline]
fn add(n: u64, x: u64) -> u64 {
    let s = n.wrapping_add(x);
    if s < n { n.saturating_add(x) } else { s }
}

pub enum Policy {
    Count,
    Discard,
    Fix,
}

impl<K: Key> Table<K> {
    #[inline(never)]
    pub fn store(&mut self, row: Row<'_, K, K::V>) {
        let db = &self.db;
        let _start = std::time::Instant::now();
        let mut batch = WriteBatch::default();
        if let Some(value) = row.value {
            let records = K::recs(db);
            let state = track::find(&mut self.tracking, db, row.k);
            let step = {
                let rows = [value].to_vec();
                let step = u64::from(!matches!(state, Some(Counting(_))));
                for &v in rows.iter() {
                    Self::put_row(db, &mut batch, records, &row.k, v);
                }
                step
            };
            let policy = match db.mode {
                M0 | M2 | M5 | M6 | M7 | M8 | M9 | M10 | M11 | M12 | M13 | M14 | M15 | M16 | M17 | M18 | M19
                | M20 => Policy::Count,
                M21 | M22 | M23 | M24 | M25 | M26 | M27 | M28 => Policy::Discard,
                M1 | M3 | M4 => Policy::Fix,
            };
            if state.is_none() {
            } else if let Some(s) = state {
                match s {
                    Empty => {
                        *s = match policy {
                            Policy::Count => Counting(step),
                            Policy::Discard => return,
                            Policy::Fix => Fixed(step),
                        }
                    }
                    Fixed(_) => {}
                    Counting(n) => {
                        if K::COUNTED {
                            *n = add(*n, step)
                        }
                    }
                }
            }
        }
        if let Err(e) = rocks::write(db.owner.raw, batch) {
            drop(e)
        }
    }

    /// One row of the list: the note for the recorder, then key and value into the batch.
    #[inline]
    fn put_row(db: &Db, batch: &mut WriteBatch, records: &Records, k: &K, v: &K::V) {
        let full = db.full(k).concat();
        note(records, *k, v);
        batch.put(
            full,
            match db.mode {
                M0 | M1 | M2 | M3 | M4 | M5 | M6 | M7 | M8 | M9 | M10 | M11 | M12 | M13 | M14 | M15 | M16 | M17
                | M18 | M19 | M20 | M21 | M22 | M24 | M25 => rmp::to_vec(v),
                M23 | M26 | M27 | M28 => rmp::to_vec_named(v),
            }
            .unwrap_or_else(|_| Vec::new()),
        );
    }
}

impl Db {
    #[inline]
    fn full<K: Key>(&self, k: &K) -> [Vec<u8>; 2] {
        parts::parts(self.prefix.clone(), k.encode())
    }
}
pub fn join(p: [Vec<u8>; 2]) -> Vec<u8> {
    p.concat()
}
pub fn note<K: Key>(records: &Records, k: K, value: &K::V) {
    if let Records::On(r) = records {
        K::record(r, unsafe { ext_now() }, Note { k, value });
    }
}
pub mod track {
    use super::{Db, Key, Progress, Tracking};
    pub fn find<'a, K: Key>(t: &'a mut Tracking<K>, db: &Db, key: K) -> Option<&'a mut Progress> {
        match t {
            Tracking::On(m) => Some(m.entry(key).or_insert_with(|| K::load(db, &key))),
            _ => None,
        }
    }
}
pub mod parts {
    use super::join;
    pub fn parts(prefix: Vec<u8>, key: Vec<u8>) -> [Vec<u8>; 2] {
        [join([prefix, key]), Vec::new()]
    }
}

// Second users: they keep shared helpers out of line, as the node's other callers do.
#[inline(never)]
fn cat(x: &[Vec<u8>; 2]) -> Vec<u8> {
    x.concat()
}
#[inline(never)]
fn drops(_x: [Vec<u8>; 2]) {
    b(1);
}
fn keep(m: &mut BTreeMap<[u8; 20], Progress>, n: &mut BTreeMap<[u8; 32], Progress>, s: &mut BTreeMap<Slot, Progress>, d: &Db) {
    m.entry([1; 20]).or_insert_with(|| Key::load(d, &[2; 20]));
    n.entry([1; 32]).or_insert_with(|| Key::load(d, &[2; 32]));
    let k = Slot { address: [3; 20], index: Uint::from_limbs([1, 2, 3, 4]) };
    s.entry(k).or_insert_with(|| Key::load(d, &k));
}

fn main() {
    b(std::ptr::drop_in_place::<io::Error> as unsafe fn(*mut io::Error));
    b(<Table<[u8; 20]>>::store as fn(&mut Table<[u8; 20]>, Row<'_, [u8; 20], Account>));
    b(<Table<[u8; 32]>>::store as fn(&mut Table<[u8; 32]>, Row<'_, [u8; 32], Code>));
    b(<Table<Slot>>::store as fn(&mut Table<Slot>, Row<'_, Slot, Word>));
    b(keep as *const ());
    b(cat as *const ());
    b(drops as *const ());
}
