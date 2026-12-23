// MIT. RE-008 #3926, x86-64 layout representatives for the shared settings release.
// The logger field grouping follows RE-001-node115-foundation-drop-layouts A97i.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::{
    cell::UnsafeCell,
    collections::{BTreeMap, HashMap},
    hash::{BuildHasherDefault, DefaultHasher},
    hint::black_box,
    mem::{offset_of, size_of},
    num::NonZeroU64,
    sync::Arc,
    time::Duration,
};

#[cfg(not(test))]
#[global_allocator]
static A: base::Jemalloc = base::Jemalloc;

// The two observer calls use the same specialization. The writer is distinct.
// Only the call boundary is modeled for these three fields.
#[repr(C)]
struct Release<const N: usize>([u64; N], fn(u64));
impl<const N: usize> Drop for Release<N> {
    #[inline(never)]
    fn drop(&mut self) {
        (self.1)(self.0[0]);
    }
}

type Table = HashMap<[u64; 3], [u64; 3], BuildHasherDefault<DefaultHasher>>;
#[repr(C)]
struct Writer(u64, UnsafeCell<Release<21>>);
#[repr(C)]
struct Index(Table, [u64; 3]);
#[repr(C, align(8))]
struct Flag(bool, u32);

// Rust drops fields in declaration order, even where their offsets are reversed.
struct Logger {
    table: Index,
    writer: Writer,
    flag: Flag,
    time: Duration,
}

// A representative 40-byte row. Width and node layout constrain this choice.
// The alternate layout tests the difference between total stride and tree layout.
#[cfg(not(alternate))]
type Key = [u8; 20];
#[cfg(not(alternate))]
type Value = [u8; 20];
#[cfg(alternate)]
type Key = [u64; 4];
#[cfg(alternate)]
type Value = u64;
enum Map {
    Flat(Vec<(Key, Value)>, u64),
    Tree(BTreeMap<Key, Value>),
}

// UnsafeCell suppresses field niches. No access through raw pointers.
#[repr(C)]
struct Start([u64; 2], String);
#[repr(C)]
struct End(UnsafeCell<Map>, [u64; 2], bool);
#[repr(C)]
struct Extra([u64; 2], NonZeroU64);

pub struct Watch {
    map: End,
    name: UnsafeCell<Start>,
    registration: up::Registration,
    first: Release<84>,
    second: Release<84>,
    extra: Extra,
    log: UnsafeCell<Option<Logger>>,
}

const _: () = {
    assert!(size_of::<Watch>() == 0x6f8);
    assert!(size_of::<(Key, Value)>() == 40);
    assert!(size_of::<Map>() == 32);
    assert!(size_of::<Option<Logger>>() == 0x108);
    assert!(offset_of!(Logger, writer) == 0);
    assert!(offset_of!(Logger, table) == 0xb8);
    assert!(offset_of!(Logger, time) == 0xf8);
    assert!(offset_of!(Watch, map) == 0x6c0);
    assert!(offset_of!(Watch, name) == 0);
    assert!(offset_of!(Watch, registration) == 0x130);
    assert!(offset_of!(Watch, first) == 0x158);
    assert!(offset_of!(Watch, second) == 0x400);
    assert!(offset_of!(Watch, log) == 0x28);
};

pub fn release(w: Arc<Watch>) {
    drop(w);
}

// Retain separate users of the nested drops in the probe.
pub fn keep() {
    black_box(std::ptr::drop_in_place::<Option<Logger>> as *const ());
    black_box(std::ptr::drop_in_place::<BTreeMap<Key, Value>> as *const ());
}

#[cfg(test)]
mod cases;
