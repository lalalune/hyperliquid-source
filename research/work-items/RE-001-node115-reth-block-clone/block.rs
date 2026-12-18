//! Layout probe for the sealed block clone. Opaque element fields model size and unwind behavior.
#![allow(dead_code)]
use bytes::Bytes;
use once_cell::sync::OnceCell;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C, align(8))]
pub struct Header([u64; 8], Bytes, [u64; 84]);
impl Clone for Header {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self(self.0, self.1.clone(), self.2)
    }
}
#[derive(Clone)]
pub struct Sealed<H> {
    hash: OnceCell<[u8; 32]>,
    header: H,
}
#[derive(Clone)]
pub struct Body<T> {
    tx: Vec<T>,
    ommers: Vec<Header>,
    withdrawals: Option<Vec<[u64; 6]>>,
}
#[repr(C)]
pub struct Block<T> {
    head: Sealed<Header>,
    body: Body<T>,
}
impl<T: Clone> Clone for Block<T> {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self {
            head: self.head.clone(),
            body: self.body.clone(),
        }
    }
}
#[repr(C)]
pub struct Tx([u128; 19], Bytes);
impl Clone for Tx {
    #[inline(never)]
    fn clone(&self) -> Self {
        Self(self.0, self.1.clone())
    }
}
#[inline(never)]
fn use_block(input: &Block<Tx>) {
    std::hint::black_box(input.clone());
}
fn main() {
    std::hint::black_box(use_block as *const ());
    std::hint::black_box(Vec::<Tx>::clone as *const ());
    std::hint::black_box(Vec::<Header>::clone as *const ());
}
