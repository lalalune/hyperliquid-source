// SPDX-License-Identifier: MIT
// Drop glue of a two-word enum whose variant 0 owns a Box of a 0x710-byte record (PerpDex at +0, a 0x510-byte
// record at +0x200), node 115 0x2ca0070 and 0x563b980. Every type here is a layout stand-in: sizes and field
// offsets come from the target drop (see README.md). The element and field drops are out-of-line calls in the
// target, so each stand-in has an out-of-line Drop that may unwind.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn touch<T>(p: &mut T) {
    if black_box(p as *mut T as usize) == 3 {
        panic!("touch")
    }
}

macro_rules! stand_in {
    ($name:ident, $words:expr) => {
        #[repr(C)]
        pub struct $name([u64; $words]);
        impl Drop for $name {
            #[inline(never)]
            fn drop(&mut self) {
                touch(&mut self.0);
            }
        }
    };
}

stand_in!(Book, 36); // 0x120-byte element of the books Vec (target drop 0x2315540)
stand_in!(FundingTracker, 46); // 0x170 bytes at +0x18 (0x2c99040)
stand_in!(TwapTracker, 11); // 0x58 bytes at +0x188 (0x2c85d40)
stand_in!(Annotation, 14); // value of the 0x78-byte (key, value) rows of the L1Map
stand_in!(Record881, 162); // 0x510 bytes at +0x200 (0x2c9f7f0)

/// Deque rows, or a BTreeMap behind the capacity niche i64::MIN (the target tests it with cmp/jno).
pub enum L1Map<K, V> {
    Deque(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

#[repr(C)]
pub struct PerpDex {
    pub books: Vec<Book>,
    pub funding_tracker: FundingTracker,
    pub twap_tracker: TwapTracker,
    pub perp_to_annotation: L1Map<u64, Annotation>,
}

#[repr(C)]
pub struct DexState {
    pub dex: PerpDex,
    pub rest: Record881,
}

/// Variant 0 owns the box; the other variant has nothing to drop. ArgPromotion passes (tag, box) in rdi, rsi.
pub enum Slot {
    Owned(Box<DexState>),
    Index(usize),
}

#[inline(never)]
fn step(x: usize) -> usize {
    if black_box(x) == 7 {
        panic!("step")
    }
    x + 1
}

// The slot is dropped only on the unwind path of step(); on the normal path it moves into take(), which keeps
// the box, so drop_in_place::<Box<DexState>> has one caller and is inlined into drop_in_place::<Slot>.
#[inline(never)]
fn take(s: Slot, r: usize) -> usize {
    match s {
        Slot::Owned(b) => {
            black_box(Box::into_raw(b));
            r
        }
        Slot::Index(i) => i + r,
    }
}

#[inline(never)]
pub fn user(s: Slot, n: usize) -> usize {
    let r = step(n);
    take(s, r)
}

fn main() {
    const _: () = assert!(std::mem::size_of::<DexState>() == 0x710);
    const _: () = assert!(std::mem::size_of::<PerpDex>() == 0x200);
    let s: Slot = black_box(Slot::Index(3));
    println!("{}", user(s, black_box(1)));
}
