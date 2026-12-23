#![allow(dead_code)]
use std::{
    collections::{BTreeMap, VecDeque},
    ptr::drop_in_place,
    sync::Arc,
};
#[cfg(target_os = "linux")]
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

use bytes::Bytes;
use std::collections::BTreeSet;
#[repr(C)]
struct Header {
    pre: (std::mem::ManuallyDrop<Vec<u8>>, [u64; 5]),
    bytes: Bytes,
    tail: [u64; 90],
}
#[repr(C)]
struct Body([u64; 9]);
#[repr(C)]
struct Block(Header, Body);
#[repr(C)]
struct Context(std::mem::ManuallyDrop<Vec<u8>>, [u64; 115]);
unsafe extern "Rust" {
    fn release_context(c: &mut Context);
    fn release_body(b: &mut Body);
}
impl Drop for Context {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_context(self) }
    }
}
impl Drop for Body {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_body(self) }
    }
}
#[repr(C)]
struct Token {
    pre: [u64; 5],
    data: Option<Bytes>,
    rest: [u64; 15],
}
enum Transfers {
    Queue(VecDeque<[u64; 4]>),
    Map(BTreeMap<[u8; 20], [u32; 2]>),
}
#[repr(C)]
struct WithHeight(Block, Option<u64>);
pub struct Engine {
    state: Record,
    latest: WithHeight,
    small: Context,
    big: Context,
    init: bool,
    native: Vec<[u64; 7]>,
    erc: Vec<Token>,
    enabled: bool,
    disabled: BTreeSet<(u8, usize)>,
    put: Transfers,
    ul: bool,
    ub: [u64; 4],
    ft: VecDeque<Token>,
    dt: bool,
}
const _: () = assert!(size_of::<Engine>() == 9944);
pub fn engine_drop() -> unsafe fn(*mut Engine) {
    drop_in_place
}
pub fn advance(
    i: &mut std::collections::btree_map::IntoIter<[u8; 20], [u32; 2]>,
) -> Option<([u8; 20], [u32; 2])> {
    i.next()
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Engine, state) == 0);
    assert!(offset_of!(Engine, latest) == 6976);
    assert!(offset_of!(Engine, latest) + offset_of!(WithHeight, 1) == 7864);
    assert!(offset_of!(Engine, small) == 7880);
    assert!(offset_of!(Engine, big) == 8824);
    assert!(offset_of!(Engine, init) == 9936);
    assert!(offset_of!(Engine, native) == 9768);
    assert!(offset_of!(Engine, erc) == 9792);
    assert!(offset_of!(Engine, enabled) == 9937);
    assert!(offset_of!(Engine, disabled) == 9880);
    assert!(offset_of!(Engine, put) == 9848);
    assert!(offset_of!(Engine, ul) == 9938);
    assert!(offset_of!(Engine, ub) == 9904);
    assert!(offset_of!(Engine, ft) == 9816);
    assert!(offset_of!(Engine, dt) == 9939);
};

// One more caller of each table drop, as each has in node 115 (0x3c27f30, 0x3c284f0, 0x3c28210).
#[inline(never)]
pub unsafe fn drop_accounts(p: *mut Row<[u8; 20], (u64, Option<bool>)>) {
    unsafe { drop_in_place(p) }
}
#[inline(never)]
pub unsafe fn drop_contracts(p: *mut Row<[u64; 2], [u64; 4]>) {
    unsafe { drop_in_place(p) }
}
#[inline(never)]
pub unsafe fn drop_storage(p: *mut Row<[u64; 7], [u64; 2]>) {
    unsafe { drop_in_place(p) }
}

fn main() {
    std::hint::black_box(engine_drop());
    std::hint::black_box(advance as fn(&mut _) -> _);
    std::hint::black_box(drop_accounts as unsafe fn(_));
    std::hint::black_box(drop_contracts as unsafe fn(_));
    std::hint::black_box(drop_storage as unsafe fn(_));
}
