//! RE-012 #3927. Compile-only layout probe for the 376-byte row dropped at
//! 0x230bc90. Names and non-owning fields are hypotheses. No node code runs.
#![allow(dead_code)]
use messages::{Address, Body, Bytes, Digest, Header, L1Map, Row, Signature, Stakes, Tc};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::sync::Arc;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Keep the header, timeout certificate and stakes callbacks out of line.
#[repr(transparent)]
struct Separate<T>(ManuallyDrop<T>);
impl<T> Drop for Separate<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: the wrapper is the sole owner and this is its only drop.
        unsafe { ManuallyDrop::drop(&mut self.0) }
    }
}
// Same storage as Address with distinct iterator instantiations.
struct Key(Address);
#[repr(C)]
struct Certificate {
    signatures: L1Map<Key, Signature>,
    rounds: [u64; 5],
    block: Digest,
}

#[repr(u64)]
#[derive(Clone, Copy)]
enum Present {
    No,
    Yes,
}

#[repr(C)]
// Invariant of this private probe: Yes means set is initialized and owned.
struct Peers {
    present: Present,
    set: std::mem::MaybeUninit<BTreeSet<Key>>,
}
struct Inner {
    stakes: ManuallyDrop<Option<Separate<Stakes>>>,
    peers: Peers,
}
impl Peers {
    #[inline(always)]
    fn reload(&self) -> u64 {
        // Force an observable reload after the callback, on both exits.
        // SAFETY: Present is repr(u64), aligned and initialized for the entire read.
        let flag = std::ptr::from_ref(&self.present).cast::<u64>();
        unsafe { flag.read_volatile() }
    }
}
#[inline(never)]
unsafe fn release_set(x: &mut BTreeSet<Key>) {
    std::ptr::drop_in_place(x);
}

// Only the exceptional path calls the separate set destructor.
struct Guard<'a>(&'a mut Peers);
impl Drop for Guard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: a live set is initialized, and unwinding skips the normal release.
        if self.0.reload() != 0 {
            unsafe { release_set(self.0.set.assume_init_mut()) }
        }
    }
}
impl Drop for Inner {
    #[inline(always)]
    fn drop(&mut self) {
        let guard = Guard(&mut self.peers);
        let live = if let Some(x) = &mut *self.stakes {
            // SAFETY: the stakes field is manually dropped exactly once.
            unsafe { std::ptr::drop_in_place(x) }
            guard.0.reload()
        } else {
            guard.0.present as u64
        };
        std::mem::forget(guard);
        // SAFETY: the guard has been disarmed and the flag identifies a live set.
        if live != 0 {
            unsafe { self.peers.set.assume_init_drop() }
        }
    }
}
struct Snap {
    inner: Inner,
    rounds: L1Map<Key, u64>,
}
struct Report {
    snapshot: Option<Snap>,
    fixed: [u64; 3],
    validator: Address,
    number: u32,
}
enum Item {
    Block(Separate<Header>),
    Split(Arc<Body>, Arc<Vec<Row>>),
    Vote([u64; 20]),
    Qc(Certificate),
    Tc(Separate<Tc>),
    Status(Report),
    Peer([u64; 12]),
    Bytes(Bytes),
    Tick(u64),
}
const _: () = {
    assert!(size_of::<Item>() == 376);
    assert!(size_of::<messages::Message>() == size_of::<Item>());
    assert!(size_of::<Certificate>() == 104);
    assert!(size_of::<(Key, Signature)>() == 96);
    assert!(size_of::<(Key, u64)>() == 32);
    assert!(std::mem::offset_of!(Inner, peers) == 0);
    assert!(std::mem::offset_of!(Inner, stakes) == 32);
    assert!(std::mem::offset_of!(Snap, rounds) == 88);
};
// Additional users keep all three tree iterators out of line.
#[inline(never)]
fn visit<V>(tree: std::collections::BTreeMap<Key, V>, f: fn(Key, V)) {
    for (k, v) in tree {
        f(k, v);
    }
}
#[inline(never)]
fn visit_set(set: BTreeSet<Key>, f: fn(Key)) {
    for k in set {
        f(k);
    }
}
#[no_mangle]
pub fn roots() {
    black_box(visit::<Signature> as fn(_, _));
    black_box(visit::<u64> as fn(_, _));
    black_box(visit_set as fn(_, _));
    black_box(messages::release_buffers as fn(_, _, _));
    black_box(std::ptr::drop_in_place::<Item> as unsafe fn(_));
}
