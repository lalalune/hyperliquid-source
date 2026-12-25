use serde_json::Error;
use small_map::SmallMap;
use std::{
    alloc::{GlobalAlloc, Layout},
    collections::{btree_map, BTreeMap},
    hint::black_box,
    io,
    ptr::drop_in_place,
};
use pairs::*;

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { malloc(l.size()) }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p, l.size(), 0) }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[inline(never)]
fn keep_bt_iter<K, V>(it: &mut btree_map::IntoIter<K, V>) -> Option<(K, V)> {
    it.next()
}

macro_rules! drop_models {
    ($($k:ty, $v:ty;)*) => {
        fn main() {
            black_box(drop_in_place::<io::Error> as unsafe fn(_));
            $(
                black_box(drop_in_place::<Result<SmallMap<$k, $v>, Error>> as unsafe fn(*mut _));
                black_box(keep_bt_iter::<$k, $v> as fn(&mut btree_map::IntoIter<$k, $v>) -> Option<($k, $v)>);
            )*
            // MultiDrop variant with out-of-line BTreeMap::drop
            black_box(drop_in_place::<Result<SmallMap<u64, MultiDrop<27>>, Error>> as unsafe fn(*mut _));
            black_box(drop_in_place::<BTreeMap<u64, MultiDrop<27>>> as unsafe fn(*mut _));
        }
    };
}

drop_models! {
    Bytes<16>, ();
    Bytes<20>, ();
    Bytes<21>, ();
    Bytes<24>, ();
    Bytes<32>, ();
    Bytes<32>, bool;
    Bytes<40>, ();
    Bytes<48>, ();
    Bytes<56>, ();
    Bytes<64>, ();
    u32, Halves<23>;
    u32, Halves<25>;
    u32, Halves<27>;
    u64, Words<22>;
    Bytes<20>, DropCopy<16>;
    u64, DropCopy<20>;
    String, Owner<String, 16>;
}
