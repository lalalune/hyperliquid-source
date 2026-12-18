#![allow(dead_code)]
mod l1_map;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Key = [u8; 20];
#[cfg(scalar)]
type Tail = u64;
#[cfg(wide)]
type Tail = [u32; 2];
#[cfg(not(any(scalar, wide)))]
type Tail = [u8; 8];
#[repr(C)]
pub struct Subscriber(pub up::Sender, pub Tail);
#[inline(never)]
pub fn prune(m: &mut l1_map::L1Map<Key, Subscriber>, set: &std::collections::BTreeSet<Key>) {
    let keep = |key: Key| !set.contains(&key);
    m.retain(|key, _| keep(*key));
}
fn main() {
    std::hint::black_box(drop_rows as *const ());
    std::hint::black_box(release as *const ());
    std::hint::black_box(up::pair as *const ());
    std::hint::black_box(up::is_closed as *const ());
    std::hint::black_box(prune as *const ());
}

const _: () = {
    assert!(std::mem::size_of::<Subscriber>() == 16);
    assert!(std::mem::size_of::<(Key, Subscriber)>() == 40);
    assert!(std::mem::size_of::<l1_map::L1Map<Key, Subscriber>>() == 32);
};

use std::mem::ManuallyDrop;
type Row = (Key, Subscriber);
#[inline(never)]
// Requires every element to be initialized and still owned by this vector.
unsafe fn release(mut rows: Vec<ManuallyDrop<Row>>) {
    // SAFETY: owned initialized rows with the layout of Row. Only the
    // allocation is automatically reclaimed, including during unwinding.
    unsafe { drop_rows(&mut rows) }
}

#[inline(never)]
// Caller must release only the storage after this call, even on unwind.
unsafe fn drop_rows(rows: &mut Vec<ManuallyDrop<Row>>) {
    let slice = std::ptr::slice_from_raw_parts_mut(rows.as_mut_ptr().cast::<Row>(), rows.len());
    unsafe { std::ptr::drop_in_place(slice) }
}
