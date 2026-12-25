// SPDX-License-Identifier: MIT
//! Vec<NonNull<u64>>::from_iter(Chain<option::IntoIter<_>, option::IntoIter<_>>), the TrustedLen collect #115 0x3d6f370
//! runs for two optional pointers (NonNull stands in for a reference of the same layout). Built only; never run.
use std::hint::black_box;
use std::ptr::NonNull;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub fn both(a: Option<NonNull<u64>>, b: Option<NonNull<u64>>) -> Vec<NonNull<u64>> {
    a.into_iter().chain(b).collect()
}
fn main() {
    let mut x = black_box(5u64);
    let p = NonNull::from(&mut x);
    let v = both(black_box(Some(p)), black_box(None));
    let w = both(black_box(None), black_box(Some(p)));
    black_box((v.len(), w.len()));
}
