//! Compile-only probe: makes rustc emit the bounded map for three value types. Never run.
#![allow(dead_code, dropping_copy_types)]
mod fifo;
mod jem_shim;
mod l1_map;
use bridge::Digest;
use fifo::BoundedMap;
use l1_map::L1Map;
use std::hint::black_box;
use std::sync::Arc;

/// Layout stand-in for the second field of the 376-byte record.
pub enum Votes {
    Many { first: L1Map<u64, [u64; 11]>, second: L1Map<u64, [u64; 11]>, rest: [u64; 24] },
    One(L1Map<u64, [u64; 11]>),
}
/// Layout stand-in: a vector of 32-byte items first, then one field with its own drop glue.
pub struct Record { items: Vec<Digest>, votes: Votes, tail: [u64; 12] }
const _: () = assert!(std::mem::size_of::<Record>() == 376);

// Each map operation has a second caller, so it stays a separate function.
macro_rules! roots { ($($name:ident: $value:ty;)*) => {
    $(pub mod $name {
        use super::*;
        #[inline(never)] pub fn insert(m: &mut BoundedMap<Digest, $value>, k: Digest, v: $value) { m.insert(k, v) }
        #[inline(never)] pub fn put(m: &mut L1Map<Digest, $value>, k: Digest, v: $value) -> Option<$value> { m.insert(k, v) }
        #[inline(never)] pub fn take(m: &mut L1Map<Digest, $value>, k: &Digest) -> Option<$value> { m.remove(k) }
        #[inline(never)] pub fn release(v: $value) { drop(v) }
        pub fn all() {
            black_box((BoundedMap::<Digest, $value>::insert as *const (), insert as *const (), put as *const (),
                take as *const (), release as *const ()));
        }
    })*
    pub fn main() { $($name::all();)* }
} }
roots! { unit: (); arc: Arc<Vec<u8>>; record: Record; }
