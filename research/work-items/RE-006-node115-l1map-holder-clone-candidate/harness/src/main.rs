//! Stand-in for the 0x80-byte value cloned by node 115 at 0x51f8a10 (see README.md).
//! Field names and element types are stand-ins chosen to match the sizes and offsets the bytes show.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::mem::{offset_of, size_of};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod holder {
    use super::*;
    use std::cell::Cell;

    /// Sorted map kept either as a B-tree or as a ring of pairs (niche: Tree has i64::MIN in the ring cap).
    #[derive(Clone)]
    pub struct Map(pub L1Map<u64, [u64; 2]>);
    #[derive(Clone)]
    pub enum L1Map<K, V> {
        Tree(BTreeMap<K, V>),
        Ring(VecDeque<(K, V)>),
    }

    /// 0x80 bytes: +0x00 a (32), +0x20 b (16), +0x30 queue, +0x50 map, +0x70 c (16).
    /// The node loads a and c before the two clone calls and b after them, so the value is not Freeze
    /// (a Cell field) and its Clone reads a, c, map, queue, b in that order.
    #[repr(C)]
    pub struct Holder {
        pub a: [Cell<u64>; 4],
        pub b: [u64; 2],
        pub queue: VecDeque<[u64; 4]>,
        pub map: Map,
        pub c: [u64; 2],
    }

    impl Clone for Holder {
        fn clone(&self) -> Holder {
            let a = self.a.clone();
            let c = self.c;
            let map = self.map.clone();
            let queue = self.queue.clone();
            Holder { a, map, queue, b: self.b, c }
        }
    }

    #[inline(never)]
    pub fn clone_holder(s: &Holder) -> Holder {
        s.clone()
    }
}
use holder::*;

const _: () = assert!(size_of::<Holder>() == 0x80);
const _: () = assert!(offset_of!(Holder, b) == 0x20 && offset_of!(Holder, queue) == 0x30);
const _: () = assert!(offset_of!(Holder, map) == 0x50 && offset_of!(Holder, c) == 0x70);

fn main() {
    let s: &Holder = black_box(unsafe { &*(black_box(8usize) as *const Holder) });
    let t = black_box(clone_holder(s));
    std::mem::forget(t);
}
