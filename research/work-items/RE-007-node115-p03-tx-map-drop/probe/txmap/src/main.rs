//! <BTreeMap as Drop>::drop (alloc, rustc 1.95) for a map of 24-byte keys to 16-byte channel handles (layout models). Compiled only, never run.
#![allow(unused, non_camel_case_types)]
use std::collections::BTreeMap;
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};

/// The allocator has its own unit, as in the owner's probe (RE-002-node115-locus-state-drop).
mod heap { #[global_allocator] static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc; }

type P = *mut u8;
#[inline(never)] fn sink(a: u32, p: P) { if black_box((a, p)).0 == 0 { panic!() } }
/// The strong-count release of Arc::drop (rustc 1.95 alloc::sync), with drop_slow a function of another crate that the
/// node reaches through the GOT slot 0x64e5b80 (0x5a8bd00).
extern "C-unwind" { fn n115_5a8bd00(p: *mut Shared); }
pub struct Shared(NonNull<AtomicUsize>);
impl Drop for Shared {
    #[inline]
    fn drop(&mut self) {
        if unsafe { self.0.as_ref() }.fetch_sub(1, Ordering::Release) != 1 { return; }
        fence(Ordering::Acquire);
        unsafe { n115_5a8bd00(self) }
    }
}
/// The 16-byte value: a shared handle at +0 and a word, with its own Drop (0x2cdacc0, tokio chan::Tx::drop in the
/// registry) that runs before the handle is released.
pub struct Tx { a: Shared, id: u64 }
impl Drop for Tx { #[inline] fn drop(&mut self) { unsafe { n115_2cdacc0(self as *mut _ as P) } } }
#[no_mangle] #[inline(never)] pub unsafe fn n115_2cdacc0(p: P) { sink(line!(), *(p as *const P)) }

pub type K = [u64; 3];
#[no_mangle] pub static K_MAP: unsafe fn(*mut BTreeMap<K, Tx>) = std::ptr::drop_in_place::<BTreeMap<K, Tx>>;

fn main() {
    black_box(unsafe { std::ptr::read_volatile(&raw const K_MAP) });
}
