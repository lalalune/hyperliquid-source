use share::Queue;
use std::hint::black_box;
use std::mem::{offset_of, size_of};
use std::sync::{Arc, atomic::AtomicU64};
include!("jem.rs");

// Potentially unwinding operations. Their implementations are outside
// this comparison.
unsafe extern "Rust" {
    fn notify(q: *mut Tx);
    fn release_tail(t: *mut Tail);
}

pub struct Tx(Arc<Queue>);
pub struct Counted(Tx, Arc<AtomicU64>, [u64; 3]);
#[cfg(not(control))]
type Key = [u8; 32];
#[cfg(control)]
type Key = [u8; 16];
type Set = std::collections::BTreeSet<[u8; 32]>;
pub enum Store {
    Tree(Set),
    List(Vec<Key>, u64),
}
#[repr(C)]
pub struct Head(Vec<Key>, u64, std::cell::UnsafeCell<Store>, [u64; 2]);
#[unsafe(no_mangle)]
pub fn consume(s: Set) -> usize {
    s.into_iter().map(|k| k[0] as usize).sum()
}
pub struct Tail([u64; 6]);

impl Drop for Tx {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { notify(self) }
    }
}

impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_tail(self) }
    }
}

pub struct Holder(Counted, Tail);
pub struct Record(Holder, Head);

const _: () = {
    assert!(size_of::<Head>() == 80 && offset_of!(Head, 2) == 32);
    assert!(size_of::<(u64, Record)>() == 176);
    assert!(offset_of!((u64, Record), 1) == 8);
    assert!(offset_of!(Record, 0) == 80);
    assert!(offset_of!(Counted, 1) == 8);
    {
        assert!(offset_of!(Holder, 0) == 0 && offset_of!(Holder, 1) == 40);
        assert!(offset_of!(Record, 1) == 0);
    }
};

#[unsafe(no_mangle)]
pub fn record_drop() {
    black_box(std::ptr::drop_in_place::<Record> as unsafe fn(*mut _));
}
