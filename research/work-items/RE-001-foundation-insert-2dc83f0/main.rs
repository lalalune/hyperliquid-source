// MIT. Compile-only layout probes.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;

#[cfg(tag)]
type Key = [u8; 4];
#[cfg(tag)]
#[repr(u64)]
pub enum Value {
    One([u64; 5]),
    Two([u64; 5]),
}

// From RE-010-i3919-exchange-begin-block-drops-wave2/probe/exch/src/lib.rs (MIT).
#[cfg(vectors)]
type Key = u64;
#[cfg(vectors)]
pub struct Inner104 {
    pub a: Vec<(u64, u64)>,
    pub b: Vec<(u64, u64)>,
    pub c: Vec<(u64, u64)>,
    pub x: u64,
}
#[cfg(vectors)]
pub struct Value {
    pub inner: Inner104,
    pub d: Vec<String>,
}

const _: () = {
    #[cfg(tag)]
    assert!(std::mem::size_of::<(Key, Value)>() == 56);
    #[cfg(vectors)]
    assert!(std::mem::size_of::<(Key, Value)>() == 112);
};

fn main() {
    std::hint::black_box(l1_map::L1Map::<Key, Value>::insert as *const ());
}
