//! Static layout witness for a Vec element drop. Compile to an object only.
#![allow(dead_code)]
use std::{collections::BTreeSet, mem::ManuallyDrop};
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;

type Id = [u8; 20];
// Niche model. The payload teardown itself is outside this comparison.
pub enum Payload {
    Bytes(ManuallyDrop<Vec<u8>>, [u64; 19]),
    T0,
    T1,
    T2,
    T3,
    T4,
    T5,
    T6,
    T7,
    T8,
    T9,
    T10,
    T11,
    #[cfg(not(one_less))]
    T12,
}
pub enum Action {
    A(Vec<u8>),
    B,
    C(Vec<u8>),
    D(Vec<u8>),
    E(Vec<u8>),
    Data(Payload),
    F([u64; 6]),
}
pub struct Entry {
    action: Action,
    ids: Option<BTreeSet<Id>>,
    #[cfg(not(short_row))]
    plain: [u64; 2],
    #[cfg(short_row)]
    plain: [u64; 1],
}

const _: () = {
    assert!(std::mem::offset_of!(Entry, action) == 32);
    assert!(std::mem::offset_of!(Entry, ids) == 0);
    assert!(std::mem::size_of::<Entry>() == if cfg!(short_row) { 216 } else { 224 });
};

unsafe extern "Rust" {
    fn retire(p: &mut Payload);
}
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: the unresolved helper is assumed to accept a live unique payload
        // and release its resources exactly once. This model is never linked.
        unsafe { retire(self) }
    }
}

// These users control code generation and keep the relevant helpers addressable.
#[no_mangle]
pub fn keep_drop() -> unsafe fn(*mut Entry) {
    std::ptr::drop_in_place
}
#[no_mangle]
pub fn keep_inner() -> unsafe fn(*mut Payload) {
    std::ptr::drop_in_place
}
#[no_mangle]
pub fn collect(s: BTreeSet<Id>) -> Vec<Id> {
    s.into_iter().collect()
}

/// Destroy only the initialized elements, leaving allocation cleanup to the caller.
///
/// # Safety
/// The caller must supply a live vector and never read or drop its elements again,
/// including on unwind. It must handle the backing allocation separately.
#[no_mangle]
pub unsafe fn dispose(v: &mut ManuallyDrop<Vec<Entry>>) {
    // SAFETY: the vector's initialized slice is exclusively borrowed for this drop.
    unsafe { std::ptr::drop_in_place(v.as_mut_slice()) }
}
