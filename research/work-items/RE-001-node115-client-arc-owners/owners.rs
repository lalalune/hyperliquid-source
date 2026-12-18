//! RE-001 #3929. Compile-only capture layout experiment. MIT.
#![allow(dead_code)]
use std::hint::black_box;
use std::sync::Arc;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Tail([u64; if cfg!(wrong) { 84 } else { 85 }]);
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self).0[0] != 42)
    }
}
#[repr(C)]
pub struct Server(u64, Remote, Aux, Tail);
struct Aux([u64; 5]);
unsafe extern "Rust" {
    fn release_aux(x: &mut Aux);
}
impl Drop for Aux {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { release_aux(self) }
    }
}

struct Entry([u64; if cfg!(wrong) { 21 } else { 22 }]);
impl Drop for Entry {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self).0[0] != 7);
    }
}
use std::collections::{BTreeMap, VecDeque};
#[repr(C)]
pub struct Cache(u64, Result<VecDeque<Entry>, BTreeMap<u64, Value>>);
#[unsafe(no_mangle)]
pub fn store(x: Arc<Cache>, y: Arc<Server>) {
    drop((x, y))
}
use std::sync::atomic::{AtomicUsize, Ordering, fence};
#[repr(transparent)]
struct Remote(std::ptr::NonNull<AtomicUsize>);
unsafe extern "C" {
    fn release_peer(remote: &mut Remote);
}
impl Drop for Remote {
    #[inline(always)]
    fn drop(&mut self) {
        if unsafe { self.0.as_ref() }.fetch_sub(1, Ordering::Release) == 1 {
            fence(Ordering::Acquire);
            unsafe { release_peer(self) };
        }
    }
}
#[unsafe(no_mangle)]
pub fn paths() {
    black_box(std::ptr::drop_in_place::<VecDeque<Entry>> as *const ());
    black_box(std::ptr::drop_in_place::<BTreeMap<u64, Value>> as *const ());
}
struct Value([u64; if cfg!(wrong) { 22 } else { 21 }]);
impl Drop for Value {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self).0[0] != 4)
    }
}
