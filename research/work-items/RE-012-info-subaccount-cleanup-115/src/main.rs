//! MIT. Compile-only model of node #115 subaccount response cleanup.
use std::collections::{BTreeMap, VecDeque};
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Type names describe observed ownership and strides. Non-owning fields
// stand for unknown data. Neither map type identifies the original keys.
type Entries<K, V> = Result<VecDeque<(K, V)>, BTreeMap<K, V>>;
type Map = Option<Entries<u64, u64>>;

#[repr(C)]
pub struct Balance([u64; 10], String, [u64; 3]);
#[repr(C)]
pub struct Escrow(String, [u64; 2]);
#[repr(C)]
pub struct Spot([u64; 2], Vec<Balance>, Vec<Escrow>, Map, Map, Map, u64);
#[repr(C)]
pub struct Position([u64; 4], String, [u64; 11]);
#[repr(C)]
pub struct State(Vec<Position>, [u64; 11]);
#[repr(C)]
pub struct Grouped(Entries<String, State>, u64);
#[repr(C)]
pub struct Payload<T>(String, T, [u8; 40]);

// Suppressing the payload niche puts Spot first in memory while Rust
// destroys Payload first. This models layout, not shared mutable access.
pub struct Row<T>(pub std::cell::UnsafeCell<Payload<T>>, pub Spot);
type Single = Row<State>;
type Multi = Row<Grouped>;

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Single, 1) == 0 && offset_of!(Multi, 1) == 0);
    assert!(offset_of!(Single, 0) == 168 && offset_of!(Multi, 0) == 168);
    assert!(size_of::<Single>() == 344 && size_of::<Multi>() == 272);
    assert!(size_of::<(String, State)>() == 136 && size_of::<Position>() == 144);
    assert!(size_of::<Balance>() == 128 && size_of::<Escrow>() == 40);
};

fn retain<T>() {
    std::hint::black_box(drop_in_place::<T> as unsafe fn(*mut T));
}

fn main() {
    retain::<Vec<Single>>();
    retain::<Single>();
    retain::<Multi>();
    retain::<State>();
    retain::<Spot>();
    retain::<std::collections::btree_map::IntoIter<u64, u64>>();
}
