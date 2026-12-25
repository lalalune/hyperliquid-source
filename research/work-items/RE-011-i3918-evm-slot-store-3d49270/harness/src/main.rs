//! Store one slot row of the EVM state table: node #115 FDE 0x3d49270..0x3d49a55 (2,021 B).
//! Names and types are models. See ../../README.md for what is observed and what is inferred.
#[cfg(not(feature = "run"))]
mod jem_shim;
#[cfg(feature = "run")]
mod run;

use std::collections::BTreeMap;
use std::hint::black_box as b;
use std::io;
use Mode::*;
use Progress::*;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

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

#[inline(never)]
fn clock(id: u32) -> (u64, u32) {
    b((id as u64, id))
}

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
    type Bytes: AsRef<[u8]>;
    fn to_bytes(&self) -> Self::Bytes;
    fn load(db: &Db, k: &Self) -> Progress;
    #[inline]
    fn recs(db: &Db) -> &Records {
        &db.records
    }
    fn record(r: &Vec<u8>, at: Time, row: Note<'_, Self, Self::V>);
}
pub struct Time(#[allow(dead_code)] [usize; 3]);
extern "Rust" {
    fn ext_now() -> Time;
}

/// 56-byte EVM storage slot key: 32-byte little-endian `U256` limb array + 20-byte address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SlotKey {
    pub address: [u8; 20],
    pub slot: [u64; 4],
}
pub struct SlotVal(#[allow(dead_code)] [u64; 4]);

extern "Rust" {
    fn load_slot(db: &Db, k: &SlotKey) -> Progress;
    fn record_slot(r: &Vec<u8>, at: Time, row: Note<'_, SlotKey, SlotVal>);
    fn ser_slot(v: &SlotVal, s: &mut rmp::Serializer) -> Result<(), rmp::Error>;
}
impl Data for SlotVal {
    #[inline(never)]
    fn ser(&self, s: &mut rmp::Serializer) -> Result<(), rmp::Error> {
        unsafe { ser_slot(self, s) }
    }
}
impl Key for SlotKey {
    type V = SlotVal;
    type Bytes = [u8; 52];
    #[inline]
    fn to_bytes(&self) -> [u8; 52] {
        #[repr(C, packed)]
        struct Raw([u8; 20], u64, u64, u64, u64);
        let a = self.slot[3];
        let b = self.slot[2];
        let c = self.slot[0];
        let d = self.slot[1];
        let c = c.to_be();
        let d = d.to_be();
        let b = b.to_be();
        let a = a.to_be();
        // `Raw` is a 52-byte `#[repr(C, packed)]` tuple of POD integers and bytes with no padding.
        unsafe { std::mem::transmute(Raw(self.address, a, b, d, c)) }
    }
    #[inline(never)]
    fn load(db: &Db, k: &Self) -> Progress {
        unsafe { load_slot(db, k) }
    }
    #[inline(never)]
    fn record(r: &Vec<u8>, at: Time, row: Note<'_, Self, SlotVal>) {
        unsafe { record_slot(r, at, row) }
    }
}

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
        let _start = clock(1);
        let mut batch = WriteBatch::default();
        if let Some(value) = row.value {
            let records = K::recs(db);
            let state = track::find(&mut self.tracking, db, row.k);
            let step = {
                let _held = [value].to_vec();
                let step = u64::from(!matches!(state, Some(Counting(_))));
                let kb = row.k.to_bytes();
                let full = parts::parts(db.prefix.clone(), kb.as_ref().to_vec()).concat();
                note(records, row.k, value);
                batch.put(
                    full,
                    match db.mode {
                        M0 | M1 | M2 | M3 | M4 | M5 | M6 | M7 | M8 | M9 | M10 | M11 | M12 | M13 | M14 | M15 | M16 | M17
                        | M18 | M19 | M20 | M21 | M22 | M24 | M25 => rmp::to_vec(value),
                        M23 | M26 | M27 | M28 => rmp::to_vec_named(value),
                    }
                    .unwrap_or_else(|_| Vec::new()),
                );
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
fn keep(s: &mut BTreeMap<SlotKey, Progress>, d: &Db) {
    s.entry(SlotKey { address: [1; 20], slot: [1; 4] })
        .or_insert_with(|| Key::load(d, &SlotKey { address: [2; 20], slot: [2; 4] }));
}

fn main() {
    b(std::ptr::drop_in_place::<io::Error> as unsafe fn(*mut io::Error));
    b(<Table<SlotKey>>::store as fn(&mut Table<SlotKey>, Row<'_, SlotKey, SlotVal>));
    b(keep as *const ());
    b(clock as *const ());
    b(cat as *const ());
    b(drops as *const ());
    #[cfg(feature = "run")]
    run::run();
}
