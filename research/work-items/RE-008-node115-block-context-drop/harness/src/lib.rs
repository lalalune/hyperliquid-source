//! Probe: drop glue of a 0x26b0-byte context value (node 115 shape 3373ed0b9d). Layout representatives.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::sync::Arc;
pub use up::{PersistentShardKvStore, Shared2};

#[derive(Clone, Copy)]
pub enum DbKind { A, B, C }

pub struct Table {
    pub prefix: Vec<u8>,
    pub db: Arc<PersistentShardKvStore>,
    pub kind: DbKind,
}

macro_rules! opaque {
    ($name:ident, $words:expr) => {
        #[repr(C)]
        pub struct $name {
            pub v: ManuallyDrop<Vec<u8>>,
            pub pad: [u64; $words],
        }
        impl Drop for $name {
            #[inline(never)]
            fn drop(&mut self) {
                if black_box(false) {
                    panic!("unreachable");
                }
                black_box(self);
            }
        }
    };
}
opaque!(Head176, 19);
opaque!(S2312a, 286);
opaque!(S2312b, 286);
opaque!(Arch88, 8);
opaque!(Bbc944, 115);

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum HeadState {
    Ready(Head176),
    Pending,
    Done,
}

pub struct A {
    pub table: Table,
    pub head: HeadState,
    pub accounts: Option<BTreeMap<u64, u64>>,
}

#[repr(C)]
pub struct B816 {
    pub head: ManuallyDrop<Vec<u8>>,
    pub pad0: [u64; 5],
    pub bytes: bytes::Bytes,
    pub pad1: [u64; 90],
    pub x: Arch88,
}

#[repr(C)]
pub struct E192 {
    pub pad0: [u64; 5],
    pub data: Option<bytes::Bytes>,
    pub pad1: [u64; 15],
}


#[repr(C)]
pub struct Inner1 {
    pub a: A,
    pub pod: [u64; 0x102],
    pub s1: S2312a,
    pub s2: S2312b,
    pub shared: Arc<Shared2>,
}

#[repr(C)]
pub struct Inner2 {
    pub inner: Inner1,
    pub map: L1Map<u64, [u64; 7]>,
}

pub struct Ctx {
    pub inner: Inner2,
    pub b: B816,
    pub c1: Bbc944,
    pub c2: Bbc944,
    pub rows: Vec<[u64; 7]>,
    pub events: Vec<E192>,
    pub names: BTreeMap<[u64; 2], u64>,
    pub index: L1Map<u64, [u64; 3]>,
    pub queue: VecDeque<E192>,
}

#[inline(never)]
pub fn keep<T>() {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
}

/// Second consumer of the map types (not recovered code): keeps dying_next out of line.
#[inline(never)]
pub fn consume<K, V>(m: BTreeMap<K, V>) -> Vec<(K, V)> {
    m.into_iter().collect()
}

#[no_mangle]
pub fn keep_all() {
    keep::<Ctx>();
    black_box(consume::<u64, [u64; 7]> as fn(_) -> _);
    black_box(consume::<u64, [u64; 3]> as fn(_) -> _);
    keep::<BTreeMap<u64, u64>>();
    keep::<BTreeMap<[u64; 2], u64>>();
}

const _: () = assert!(std::mem::size_of::<A>() == 0xf8);
const _: () = assert!(std::mem::size_of::<Ctx>() == 0x26b0);
const _: () = assert!(std::mem::offset_of!(Ctx, b) == 0x1b40);
const _: () = assert!(std::mem::offset_of!(Ctx, c2) == 0x2278);
const _: () = assert!(std::mem::offset_of!(Ctx, names) == 0x2698);
