#![no_main]
use std::collections::BTreeSet;
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle]
pub fn release(set: &mut BTreeSet<String>, key: &String) -> bool {
    set.remove(key)
}
#[no_mangle]
pub fn take(set: &mut BTreeSet<String>, key: &str) -> Option<String> {
    set.take(key)
}
