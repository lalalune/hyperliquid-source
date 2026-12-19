// Upstream crate of the probe, compiled as an rlib by build.sh and never run. It stands for the crates the node
// links: the allocator crate (jemalloc), tokio (JoinError), anyhow (a thin error pointer) and the hyper fork
// (HttpConnector Config). Types are layout-equivalent stand-ins, not the original definitions.
#![allow(non_camel_case_types, dead_code)]
use std::alloc::{GlobalAlloc, Layout};
use std::any::Any;
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::ptr::NonNull;
use std::sync::Arc;

// The node links jemalloc through its sized-deallocation ABI; this allocator calls the same entry points. Its
// GlobalAlloc impl lives in an upstream crate, as tikv-jemallocator's does; with the impl in the final crate the
// landing pad of 0x2de7030 keeps <Box<dyn Any + Send> as Drop>::drop out of line instead.
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
pub struct Jemalloc;
#[inline]
fn flags(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(&l);
        if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), flags(&l)) }
}
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

// anyhow::Error representation: a thin pointer to a value whose first word is a vtable whose first slot drops it.
pub struct ErrVTable { pub object_drop: unsafe fn(NonNull<ErrHeader>) }
pub struct ErrHeader { pub vtable: &'static ErrVTable }
pub struct ThinError(pub NonNull<ErrHeader>);
impl Drop for ThinError {
    fn drop(&mut self) { unsafe { (self.0.as_ref().vtable.object_drop)(self.0) } }
}

// tokio::task::JoinError: { repr: Cancelled | Panic(Box<dyn Any + Send>), id: Id(NonZeroU64) }.
pub struct Id(pub NonZeroU64);
pub enum Repr { Cancelled, Panic(Box<dyn Any + Send + 'static>) }
pub struct JoinError { pub repr: Repr, pub id: Id }

// A 0x90-byte connector Config whose only owned field is an Option of a B-tree map at +0x20 (explicit tag) and
// +0x28 (root, height, length). The map's value type only decides whether its destructor stays out of line.
#[derive(Clone)]
#[repr(C)]
pub struct Config { pub a: [u64; 4], pub map: Option<BTreeMap<u64, Vec<String>>>, pub b: [u32; 6], pub c: [u64; 7] }
pub struct Connector { pub config: Arc<Config> }
impl Connector {
    pub fn new() -> Connector { Connector { config: Arc::new(Config { a: [0; 4], map: None, b: [0; 6], c: [0; 7] }) } }
    fn config_mut(&mut self) -> &mut Config { Arc::make_mut(&mut self.config) }
    pub fn set_a(&mut self, v: u64) { self.config_mut().a[0] = v; }
    pub fn set_b(&mut self, v: u32) { self.config_mut().b[1] = v; }
}
// Keeps out-of-line Arc::<Config>::make_mut and Arc::<Config>::drop_slow in this crate.
pub fn keep_config() { std::hint::black_box(Arc::<Config>::make_mut as fn(&mut Arc<Config>) -> &mut Config); }
