//! MIT. RE-002 #11389: layout-equivalent drop_in_place for node #115 0x1718220 (279 B, alloy_consensus::Signed<TxEip7702> drop with bytes 1.11.1 layout).
#![allow(dead_code, private_interfaces)]
mod allocator;
use std::hint::black_box;
use std::sync::OnceLock;
use std::sync::atomic::AtomicPtr;

#[repr(C)]
struct BytesVtable {
    f0: usize, f1: usize, f2: usize, f3: usize,
    drop_fn: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}
#[repr(C)]
struct BytesLike {
    vtable: &'static BytesVtable,
    ptr: *const u8,
    len: usize,
    data: AtomicPtr<()>,
}
impl Drop for BytesLike {
    #[inline]
    fn drop(&mut self) {
        unsafe { (self.vtable.drop_fn)(&mut self.data, self.ptr, self.len) }
    }
}

#[repr(C)]
struct AccessListItem { storage_keys: Vec<[u8; 32]>, address: [u8; 24] }
const _: () = assert!(std::mem::size_of::<AccessListItem>() == 0x30);

#[repr(C)]
struct Auth136([u64; 0x88 / 8]);
const _: () = assert!(std::mem::size_of::<Auth136>() == 0x88);

struct Tx7702Exact {
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    to: [u8; 20],
    value: [u64; 4],
    access_list: Vec<AccessListItem>,
    authorization_list: Vec<Auth136>,
    input: BytesLike,
}
pub struct Signed7702 {
    tx: Tx7702Exact,
    signature: ([u64; 4], [u64; 4], bool),
    hash: OnceLock<[u8; 32]>,
}

fn main() {
    black_box(core::ptr::drop_in_place::<Signed7702> as *const ());
}
