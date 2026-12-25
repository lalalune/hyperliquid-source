// SPDX-License-Identifier: MIT
use book_support::{Book, Half, Level, l1_map::L1Map};
use indexmap::IndexMap;
use std::num::NonZeroU64;

#[unsafe(no_mangle)]
#[inline(never)]
pub fn book(asset: usize, price: NonZeroU64) -> Book {
    book_support::book(asset, price)
}
#[unsafe(no_mangle)]
#[inline(never)]
pub fn push(v: &mut Vec<Book>, asset: usize, price: NonZeroU64) {
    v.push(book(asset, price))
}
fn main() {
    use std::collections::BTreeMap;
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(book_support::collection_roots as *const ());
    black_box(push as *const ());
    black_box(book_support::grow_books as *const ());
    black_box(L1Map::<NonZeroU64, Level>::get as *const ());
    black_box(drop_in_place::<BTreeMap<(u64, u32), usize>> as *const ());
    black_box(drop_in_place::<Book> as *const ());
    black_box(drop_in_place::<Half> as *const ());
    black_box(drop_in_place::<[Half; 2]> as *const ());
    black_box(drop_in_place::<IndexMap<u64, usize, ()>> as *const ());
}
