#![allow(dead_code)]
use std::{
    collections::{BTreeMap, VecDeque},
    ptr::drop_in_place,
    sync::Arc,
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Path {
    prefix: Vec<u8>,
    db: Arc<dep::Database>,
    tag: u64,
}
#[repr(C)]
// Stand-in for a niche-bearing field. The external release owns all its contents.
struct Writer {
    path: std::mem::ManuallyDrop<Vec<u8>>,
    rest: [u64; 19],
}
impl Drop for Writer {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { flush(self) }
    }
}
unsafe extern "Rust" {
    fn flush(w: &mut Writer);
}
enum Pending {
    Open(Writer),
    Empty,
    Closed,
}
enum Buffer<K, V> {
    Missing,
    Live(BTreeMap<K, V>),
}
struct Row<K, V> {
    path: Path,
    writer: Pending,
    map: Buffer<K, V>,
    bytes: [u64; 258],
}
enum History {
    Deque(VecDeque<[u64; 8]>),
    Tree(BTreeMap<[u64; 6], [u64; 2]>),
}
#[repr(C)]
struct Current {
    a: Row<[u8; 20], (u64, Option<bool>)>,
    b: Row<[u64; 2], [u64; 4]>,
    c: Row<[u64; 7], [u64; 2]>,
    current: Arc<dep::Hub>,
}
#[repr(C)]
pub struct Record {
    current: Current,
    history: History,
}
const _: () = assert!(size_of::<Record>() == 6976);
#[unsafe(no_mangle)]
pub fn record() -> unsafe fn(*mut Record) {
    drop_in_place
}
#[unsafe(no_mangle)]
pub fn next(
    i: &mut std::collections::btree_map::IntoIter<[u64; 6], [u64; 2]>,
) -> Option<([u64; 6], [u64; 2])> {
    i.next()
}

const _: () = {
    type Accounts = Row<[u8; 20], (u64, Option<bool>)>;
    assert!(size_of::<Accounts>() == 0x908);
    assert!(std::mem::offset_of!(Accounts, bytes) == 0xf8);
    assert!(std::mem::offset_of!(Accounts, map) == 0);
    assert!(std::mem::offset_of!(Accounts, path) == 0x20);
    assert!(std::mem::offset_of!(Accounts, writer) == 0x48);
    assert!(std::mem::offset_of!(Current, current) == 0x1b18);
    assert!(std::mem::offset_of!(Record, history) == 0x1b20);
};

#[cfg(rows)]
#[unsafe(no_mangle)]
fn accounts() -> unsafe fn(*mut Row<[u8; 20], (u64, Option<bool>)>) {
    drop_in_place
}
#[cfg(rows)]
#[unsafe(no_mangle)]
fn compact() -> unsafe fn(*mut Row<[u64; 2], [u64; 2]>) {
    drop_in_place
}

#[cfg(engine)]
include!("engine.rs");
