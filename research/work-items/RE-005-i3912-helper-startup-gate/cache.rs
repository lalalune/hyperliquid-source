//! Compile-only Rust cache teardown and suspended future model for #115.
//! No foreign definitions are supplied. No linked executable is produced.
//! Tree, allocator, optional table and handle layouts adapt MIT code from
//! RE-001-i3929-vault-vector-cleanup, RE-001-node115-lru-record-drop,
//! and RE-001-i3929-paired-flag-unwind. See README.md for the pinned versions.
#![allow(dead_code)]
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, DefaultHasher};
use std::hint::black_box;
use std::mem::{align_of, offset_of, size_of};
use std::time::Duration;

extern "C-unwind" {
    fn release_aux(p: *mut u8);
    fn release_part(p: *mut u8);
    fn release_users(p: *mut u8);
    fn release_registry(p: *mut u8);
}
// Opaque cleanup boundaries. The calls model each potentially unwinding
// dependency separately without assigning semantics to its internals.
pub struct U<const P: usize>(u64, [u64; P]);
impl<const P: usize> Drop for U<P> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            release_aux(self as *mut _ as *mut u8);
        }
    }
}
#[repr(C)]
pub struct At<const P: usize, T, const Q: usize>([u64; P], T, [u64; Q]);
// The 48-byte buckets and nanosecond niche constrain the layout. The hasher is unknown.
type M<K, V> = HashMap<K, V, BuildHasherDefault<DefaultHasher>>;
#[repr(C, align(8))]
pub struct Q8(bool, [u32; 1]);
pub struct A97i {
    t: At<0, M<[u64; 3], [u64; 3]>, 3>,
    w: At<1, U<20>, 1>,
    q: Q8,
    d: Duration,
}
pub struct Ext(std::num::NonZeroU64, [u64; 4]);
impl Drop for Ext {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { release_registry(self as *mut _ as *mut u8) }
    }
}
pub struct X(std::num::NonZeroU64, [u64; 84]);
impl Drop for X {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            release_part(self as *mut _ as *mut u8);
        }
    }
}
use std::ptr::NonNull;
#[repr(C)]
pub struct Tree {
    root: Option<NonNull<u8>>,
    height: usize,
    len: usize,
}
#[derive(Clone, Copy)]
#[repr(u64)]
enum End {
    Empty,
    Full {
        slot: usize,
        node: NonNull<u8>,
        height: usize,
    },
}
#[repr(C)]
struct Drain {
    front: End,
    back: End,
    left: usize,
}
#[repr(C)]
struct Step {
    node: *mut u8,
    height: usize,
    slot: usize,
}
extern "C-unwind" {
    fn next_entry(d: &mut Drain) -> Step;
}
#[inline(never)]
fn dying_next(d: &mut Drain) -> Step {
    unsafe { next_entry(d) }
}
impl Drop for Tree {
    #[inline(always)]
    fn drop(&mut self) {
        let mut iter = match self.root {
            None => Drain {
                front: End::Empty,
                back: End::Empty,
                left: 0,
            },
            Some(node) => {
                let edge = End::Full {
                    node,
                    height: self.height,
                    slot: 0,
                };
                Drain {
                    front: edge,
                    back: edge,
                    left: self.len,
                }
            }
        };
        while !dying_next(&mut iter).node.is_null() {}
    }
}

#[derive(Default)]
pub enum VaultRelationship {
    #[default]
    Normal,
    Child,
    Parent {
        child_addresses: Tree,
    },
}

pub struct VaultSummary {
    pub name: String,
    pub vault_address: [u8; 20],
    pub leader: [u8; 20],
    pub tvl: f64,
    pub is_closed: bool,
    pub relationship: VaultRelationship,
    pub create_time_millis: u64,
}

// Mutex is an eight-byte header model for the observed lock.
#[repr(C)]
pub struct Locked(std::sync::Mutex<Vec<VaultSummary>>, u8);
#[repr(C)]
pub struct Header([u64; 2], Vec<u8>);
pub struct Vault {
    entries: Locked,
    bytes: Header,
    ext: Ext,
    x1: X,
    x2: X,
    opt: Option<A97i>,
}
const _: () = {
    assert!(size_of::<VaultSummary>() == 0x78);
    assert!(size_of::<Users>() == 0x6f8);
    assert!(align_of::<Vault>() == 8);
    assert!(size_of::<Vault>() == 0x6d0);
    assert!(offset_of!(Vault, bytes) + offset_of!(Header, 1) == 0x10);
    assert!(offset_of!(Vault, opt) == 0x28);
    assert!(offset_of!(Vault, ext) == 0x130);
    assert!(offset_of!(Vault, x1) == 0x158 && offset_of!(Vault, x2) == 0x400);
    assert!(offset_of!(Vault, entries) == 0x6a8);
    assert!(offset_of!(Vault, entries) + offset_of!(Locked, 1) == 0x6c8);
};
fn main() {
    emit(driver);
    black_box(std::ptr::drop_in_place::<Vault> as *const ());
    black_box(std::ptr::drop_in_place::<X> as *const ());
    black_box(std::ptr::drop_in_place::<Option<A97i>> as *const ());
    black_box(std::ptr::drop_in_place::<A97i> as *const ());
}
use std::alloc::{GlobalAlloc, Layout};
extern "C" {
    fn allocate(size: usize, align: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
// External allocation ABI model. Only sized frees occur in the two compared bodies.
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        allocate(l.size(), l.align())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        std::hint::assert_unchecked(!p.is_null() && l.size() != 0);
        sdallocx(
            p,
            l.size(),
            if l.align() <= 16 && l.align() <= l.size() {
                0
            } else {
                l.align().trailing_zeros() as i32
            },
        )
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
#[repr(transparent)]
pub struct Handle(NonNull<AtomicUsize>);
extern "C-unwind" {
    fn slow(p: *mut NonNull<AtomicUsize>);
}
impl Drop for Handle {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0.as_ref().fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                slow(&mut self.0)
            }
        }
    }
}
pub struct Users([u64; 223]);
impl Drop for Users {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            release_users(self as *mut _ as *mut u8);
        }
    }
}
// Eighty result bytes are copied after the pending check. The resulting
// cache occupies a different slot and is never dropped in a suspended state.
pub struct Metadata([u64; 10]);
pub struct Outcome([u64; 216]);
extern "Rust" {
    fn cache(v: Vec<VaultSummary>) -> Vault;
    fn users(p: &Handle) -> Users;
    fn vault_future(p: &Handle) -> Pin<Box<dyn Future<Output = Vec<VaultSummary>>>>;
    fn meta_future(p: &Handle) -> Pin<Box<dyn Future<Output = Metadata>>>;
    fn outcome(result: Metadata) -> Outcome;
}
async fn vault(p: &Handle) -> Vec<VaultSummary> {
    unsafe { vault_future(p) }.await
}
async fn meta(p: &Handle) -> Metadata {
    unsafe { meta_future(p) }.await
}
async fn driver(handle: Handle) -> (Users, Vault, Outcome) {
    // The temporaries in this tuple cross distinct suspension points.
    #[cfg(not(separate_locals))]
    let out = (
        unsafe { users(&handle) },
        unsafe { cache(vault(&handle).await) },
        unsafe { outcome(meta(&handle).await) },
    );
    #[cfg(separate_locals)]
    {
        let user = unsafe { users(&handle) };
        let summaries = unsafe { cache(vault(&handle).await) };
        let info = unsafe { outcome(meta(&handle).await) };
        drop(handle);
        (user, summaries, info)
    }
    #[cfg(not(separate_locals))]
    {
        drop(handle);
        out
    }
}
fn emit<F: Future>(_: impl FnOnce(Handle) -> F) {
    black_box(std::ptr::drop_in_place::<F> as *const ());
}
