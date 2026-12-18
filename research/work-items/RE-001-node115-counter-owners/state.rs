//! MIT. Compile-only counter layout probe. No code from the capture.
//! Writer and the row types model cleanup, not the full runtime types.
#![allow(dead_code)]
use std::{
    cell::UnsafeCell,
    collections::HashMap,
    hint::black_box,
    ptr::drop_in_place,
    sync::{Arc, atomic::AtomicU8},
};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Context = base::FileModTimeTracker<u64>;
#[repr(C)]
struct Writer(String, Box<dyn Send>, [u64; 17]);
impl Drop for Writer {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.0.len()) != 1);
    }
}
type A = HashMap<u64, [u64; 4]>;
type B = HashMap<u64, [u64; 3]>;
type C = HashMap<[u8; 16], u8>;
#[repr(C)]
struct Named(u64, u64, String);
#[repr(C)]
struct Period(std::num::NonZeroU64, u64, fn(&std::net::IpAddr) -> bool);
#[cfg(not(swapped))]
struct State(A, Period, B, Named, Option<Context>, C, Option<Writer>, B);
#[cfg(swapped)]
struct State(B, Period, A, Named, Option<Context>, C, Option<Writer>, B);
#[repr(C)]
pub struct Shared(AtomicU8, UnsafeCell<State>);

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Context>() == 0x50);
    assert!(offset_of!(Context, path) == 0);
    assert!(offset_of!(Context, value) == 0x18);
    assert!(offset_of!(Context, checks) == 0x20);
    assert!(offset_of!(Context, error) == 0x38);
    assert!(offset_of!(Context, modified) == 0x40);
    assert!(size_of::<State>() == 0x200);
    assert!(offset_of!(State, 0) == 0x128);
    assert!(offset_of!(State, 1) + offset_of!(Period, 2) == 0x168);
    assert!(offset_of!(State, 2) == 0x170);
    assert!(offset_of!(State, 3) == 0);
    assert!(offset_of!(State, 4) == 0x28);
    assert!(offset_of!(State, 5) == 0x1a0);
    assert!(offset_of!(State, 6) == 0x78);
    assert!(offset_of!(State, 7) == 0x1d0);
    assert!(offset_of!(Shared, 1) == 8);
};
// Retain related specializations so the optimizer sees shared cleanup.
// Arc<State> is also a negative control for the missing wrapper.
fn main() {
    black_box(drop_in_place::<State> as *const ());
    black_box(drop_in_place::<Writer> as *const ());
    black_box(drop_in_place::<Arc<Shared>> as *const ());
    black_box(drop_in_place::<Arc<Writer>> as *const ());
    black_box(drop_in_place::<Arc<State>> as *const ());
    black_box(drop_in_place::<Arc<(State, State)>> as *const ());
}
pub mod release {
    #[unsafe(no_mangle)]
    pub fn release_shared(value: std::sync::Arc<super::Shared>) {
        drop(value)
    }
}
