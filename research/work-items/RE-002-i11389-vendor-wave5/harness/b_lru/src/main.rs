#![forbid(unsafe_code)]
#![allow(dead_code)]
use core::hash::{Hash, Hasher};
use core::num::NonZeroUsize;
use lru::LruCache;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Addr([u8; 20]);

impl Hash for Addr {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Tag5 {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
    E = 4,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct Val8 {
    head: [u32; 5],
    tag: Tag5,
    pad: [u8; 3],
    tail: [u64; 3],
}

fn main() {
    let mut c: LruCache<Addr, Val8> = LruCache::new(NonZeroUsize::new(16).unwrap());
    let k = black_box(Addr([1u8; 20]));
    let v = black_box(Val8 { head: [0; 5], tag: Tag5::A, pad: [0; 3], tail: [0; 3] });
    black_box(c.put(k, v));
    black_box(c.put(black_box(Addr([2u8; 20])), black_box(v)));
    black_box(c.pop(&k));
    black_box(c.get(&k));
    black_box(c);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn lru_entry_layout_matches_node115() {
        assert_eq!((size_of::<Val8>(), align_of::<Val8>()), (48, 8));
        assert_eq!(offset_of!((Addr, Val8), 1) + offset_of!(Val8, tag), 0x2c);
        assert_eq!(size_of::<Option<(Addr, Val8)>>(), 72);
        let mut c = LruCache::new(NonZeroUsize::new(2).unwrap());
        let k1 = Addr([1u8; 20]);
        let k2 = Addr([2u8; 20]);
        let k3 = Addr([3u8; 20]);
        let v = Val8 { head: [1; 5], tag: Tag5::C, pad: [0; 3], tail: [7; 3] };
        assert!(c.put(k1, v).is_none());
        assert!(c.put(k2, v).is_none());
        assert!(c.put(k3, v).is_none());
        assert!(c.get(&k1).is_none());
        assert!(c.pop(&k2).is_some());
    }
}
