//! 0x2933d10: release of an optional vote record.
use base::L1Map;
use std::collections::BTreeMap;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Address = [u8; 20];
type Set = L1Map<Address, ()>;
pub struct Pair(Set, Set);
#[repr(C)]
pub struct Votes(L1Map<(), Pair>, u64);
#[repr(C)]
pub struct Record {
    name: String,
    votes: L1Map<(), Votes>,
    numbers: [u64; 2],
    by_address: L1Map<Address, u64>,
    rest: [u64; 3],
}

#[inline(never)]
pub fn release(record: Option<Record>) {
    record.map(drop);
}

/// Reached through pointers, so that the callees stay out of line.
fn keep<T: Copy>(value: T) {
    black_box(value);
    black_box(value);
}
fn main() {
    keep(release as fn(Option<Record>));
    keep(core::ptr::drop_in_place::<L1Map<Address, u64>> as unsafe fn(*mut L1Map<Address, u64>));
    keep(core::ptr::drop_in_place::<BTreeMap<Address, u64>> as unsafe fn(*mut BTreeMap<Address, u64>));
    keep(core::ptr::drop_in_place::<BTreeMap<(), Votes>> as unsafe fn(*mut BTreeMap<(), Votes>));
    keep(core::ptr::drop_in_place::<[((), Votes)]> as unsafe fn(*mut [((), Votes)]));
}
