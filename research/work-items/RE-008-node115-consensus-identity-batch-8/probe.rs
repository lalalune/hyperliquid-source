#![allow(dead_code)]
use std::{
    hint::black_box,
    sync::atomic::{AtomicUsize, Ordering},
};
#[path = "node/src/consensus/rpc.rs"]
mod rpc_prefix;
use rpc_prefix::{Key, Lookup, Request};
pub struct Store([usize; 11]);
#[repr(C)]
pub struct Base {
    prefix: [usize; 2],
    store: Store,
    trace_state: usize,
}
pub struct Env {
    pub base: &'static Base,
}
#[repr(C)]
pub struct Source(&'static str, u32);
// Keep tracing and the eventual lookup opaque to the collector.
#[track_caller]
#[inline(never)]
pub fn trace(state: &usize, args: (&Store, &Key, &Source), flag: bool) -> Option<Handle> {
    black_box((state, args, flag, std::panic::Location::caller()));
    if black_box(false) {
        panic!()
    }
    black_box(None)
}
impl Lookup for Env {
    type Handle = Handle;
    #[inline(always)]
    fn lookup(&self, k: &Key) -> Option<Handle> {
        let store = &self.base.store;
        let caller = std::panic::Location::caller();
        let source = Source(caller.file(), caller.line());
        trace(&self.base.trace_state, (store, k, &source), false)
    }
}
#[unsafe(no_mangle)]
pub fn lookup(req: &mut Request<Env>) -> Vec<Handle> {
    rpc_prefix::collect_prefix(req)
}
mod allocator;

// Keep reserve generic across element sizes and trace callable with other flags.
#[unsafe(no_mangle)]
pub fn reserve(v: &mut Vec<u8>, n: usize) {
    v.reserve(n)
}

#[repr(transparent)]
pub struct Handle(&'static AtomicUsize);
unsafe extern "Rust" {
    fn release(refcount: &mut Handle);
}
impl Drop for Handle {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0.fetch_sub(1, Ordering::Release) == 1 {
            std::sync::atomic::fence(Ordering::Acquire);
            // The final-release ABI is an unresolved import. This probe is never run.
            unsafe { release(self) }
        }
    }
}
#[unsafe(no_mangle)]
pub fn retain(state: &usize, args: (&Store, &Key, &Source), flag: bool) -> Option<Handle> {
    trace(state, args, flag)
}

const _: () = {
    assert!(std::mem::offset_of!(Base, store) == 0x10);
    assert!(std::mem::offset_of!(Base, trace_state) == 0x68);
    assert!(std::mem::offset_of!(Request<'_, Env>, failed) == 0x18);
    assert!(std::mem::size_of::<Option<Handle>>() == 8);
};
