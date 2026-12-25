// MIT. Standard-library and low-level dependency compiler probes.
use std::collections::{BTreeMap, LinkedList};
use std::hint::black_box;
use std::ptr::drop_in_place;
use once_cell::sync::OnceCell;

include!(env!("ALLOCATOR"));

#[inline(never)]
fn install(cache: &OnceCell<Vec<String>>, value: Vec<String>) {
    let _ = cache.set(value);
}
#[inline(never)]
fn build_error(text: String) -> anyhow::Error {
    anyhow::Error::msg(text)
}
#[inline(never)]
fn order(args: &mut [String]) {
    args.sort();
}

fn main() {
    black_box(install as *const ());
    black_box(build_error as *const ());
    black_box(order as *const ());
    black_box(drop_in_place::<LinkedList<Vec<String>>> as *const ());
    black_box(drop_in_place::<LinkedList<Vec<Vec<u8>>>> as *const ());
    black_box(BTreeMap::<String, u64>::insert as *const ());
    black_box(BTreeMap::<Vec<u8>, u64>::insert as *const ());
}
