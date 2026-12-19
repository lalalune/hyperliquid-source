//! Harness for alloc::boxed::box_new_uninit, the out-of-line allocation helper that rustc 1.95 emits
//! for Box::new and vec![x] when the call site is cold. Callers pass constant layouts, so LLVM drops the
//! jemalloc alignment test and the helper calls malloc directly.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;

#[cold]
#[inline(never)]
fn slow_path() {
    black_box(0u8);
}

#[inline(never)]
pub fn one_address(hit: bool, address: [u8; 20]) -> Vec<[u8; 20]> {
    if hit {
        slow_path();
        return vec![address];
    }
    Vec::new()
}

#[inline(never)]
pub fn boxed_words(hit: bool, words: [u64; 7]) -> Option<Box<[u64; 7]>> {
    if hit {
        slow_path();
        return Some(Box::new(words));
    }
    None
}

#[inline(never)]
pub fn boxed_bytes(hit: bool, bytes: [u8; 40]) -> Option<Box<[u8; 40]>> {
    if hit {
        slow_path();
        return Some(Box::new(bytes));
    }
    None
}

fn main() {
    black_box(one_address(black_box(true), black_box([1; 20])));
    black_box(boxed_words(black_box(true), black_box([2; 7])));
    black_box(boxed_bytes(black_box(true), black_box([3; 40])));
}
