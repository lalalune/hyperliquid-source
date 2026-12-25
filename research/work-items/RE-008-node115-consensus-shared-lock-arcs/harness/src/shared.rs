//! Values behind a named, observed lock, and the shared allocations that hold them.
//! The lock record is the one of RE-012-i3927-node-runtime-dec24-wave3.
use crate::opaque::{Opaque, OpaqueNiche};
use lock::Registered;
use lru::LruCache;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::ptr::drop_in_place;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Tag {
    A = 0,
}

/// Leading words without drop glue. The tag niche keeps them in front.
#[repr(C)]
pub struct Lead {
    tag: Tag,
    word: u64,
}

#[derive(Default)]
pub struct Hasher(u64);
impl std::hash::BuildHasher for Hasher {
    type Hasher = std::collections::hash_map::DefaultHasher;
    fn build_hasher(&self) -> Self::Hasher {
        Default::default()
    }
}

/// Optional record with a table of 48-byte buckets; None is a nanosecond value.
pub struct Stamp {
    k: u64,
    table: HashMap<u64, [u64; 5], Hasher>,
    writer: Opaque<100, 0x15>,
    b: u64,
    s: (NonZeroU64, [u64; 2]),
    at: Duration,
}

/// The lock: its value is declared first and placed last.
pub struct Lock<T> {
    value: Mutex<T>,
    lead: Lead,
    name: String,
    registered: Registered,
    read: OpaqueNiche<102, 0x54>,
    write: OpaqueNiche<102, 0x54>,
    last: Option<Stamp>,
}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

/// Boxed error whose first word points to a table that starts with its drop function (the shape of `anyhow::Error`).
pub struct ErrPtr(std::ptr::NonNull<&'static unsafe fn(std::ptr::NonNull<()>)>);
impl Drop for ErrPtr {
    fn drop(&mut self) {
        unsafe { (**self.0.as_ref())(self.0.cast()) }
    }
}

/// A file name, the numbered rows read from it and the last error.
#[repr(C)]
pub struct Tracked {
    name: String,
    rows: L1Map<u64, (String, u64)>,
    words: [u64; 3],
    error: Option<ErrPtr>,
    more: [u64; 3],
}

pub type Recent = LruCache<[u64; 3], [u64; 6]>;

/// Second users of the tree iterator, so that it stays out of line.
#[inline(never)]
pub fn map_rows(map: BTreeMap<u64, (String, u64)>) -> Vec<(u64, (String, u64))> {
    map.into_iter().collect()
}

#[inline(never)]
pub fn keep() {
    black_box(map_rows as fn(_) -> _);
    black_box(drop_in_place::<Option<Stamp>> as unsafe fn(_));
}
const _: () = assert!(size_of::<Lock<Tracked>>() == 0x720);
