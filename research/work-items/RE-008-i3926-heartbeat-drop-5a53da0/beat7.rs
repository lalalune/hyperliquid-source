#![allow(dead_code)]
use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    ptr::{drop_in_place, NonNull},
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Big(BTreeMap<K, V>),
}
use std::{
    fs::File,
    io::{BufWriter, Write},
};
// Layout model only. The actual rolling writer has additional lazy-open logic.
struct Liner(Option<BufWriter<File>>, String, [u64; 3]);
impl Drop for Liner {
    fn drop(&mut self) {
        if let Some(file) = self.0.as_mut() {
            drop(file.flush());
        }
    }
}
#[repr(C)]
struct Registration(String, [u64; 3]);
impl Drop for Registration {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
struct Writer(Option<Liner>, String, Registration, [u64; 3]);
// The target indirect tail jump uses the first word of the table.
// A populated pointer must reference a live header until the callback runs.
struct Task(Option<NonNull<Header>>);
struct Header(&'static fn(*mut Header));
impl Drop for Task {
    fn drop(&mut self) {
        if let Some(p) = self.0 {
            unsafe {
                ((*p.as_ptr()).0)(p.as_ptr());
            }
        }
    }
}
#[repr(C)]
struct Context(String, [u64; 5], Task, [u64; 2]);
// Only drop order, sizes and alignments are under test.
type A = Map<u64, (Map<u64, [u64; 3]>, [u64; 2])>;
type B = Map<[u8; 20], [u64; 3]>;
type C = Map<[u8; 20], [u64; 13]>;
type D = Map<[u64; 3], Writer>;
struct Heartbeat(A, B, C, D, Writer, Context, [u32; 3]);
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Heartbeat>() == 0x198);
    assert!(offset_of!(Heartbeat, 4) == 0);
    assert!(offset_of!(Heartbeat, 5) == 0xb0);
    assert!(offset_of!(Heartbeat, 0) == 0x108);
    assert!(offset_of!(Heartbeat, 1) == 0x128);
    assert!(offset_of!(Heartbeat, 2) == 0x148);
    assert!(offset_of!(Heartbeat, 3) == 0x168);
    assert!(offset_of!(Heartbeat, 6) == 0x188);
};
fn iter<K, V>() {
    black_box(<std::collections::btree_map::IntoIter<K, V> as Iterator>::next as *const ());
}
fn main() {
    iter::<u64, [u64; 3]>();
    iter::<[u8; 20], [u64; 3]>();
    iter::<[u8; 20], [u64; 13]>();
    black_box(drop_in_place::<Writer> as *const ());
    black_box(drop_in_place::<[(u64, (Map<u64, [u64; 3]>, [u64; 2]))]> as *const ());
    black_box(drop_in_place::<Heartbeat> as *const ());
    black_box(drop_in_place::<Context> as *const ());
    black_box(drop_in_place::<A> as *const ());
    black_box(drop_in_place::<B> as *const ());
    black_box(drop_in_place::<C> as *const ());
    black_box(drop_in_place::<D> as *const ());
}
