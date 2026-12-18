use messages::{Address, L1Map, Signature};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Timeout(L1Map<Address, Signature>, [u64; 24]);

#[inline(never)]
fn same<K, V>(map: L1Map<K, V>, f: fn(K, V)) {
    match map {
        L1Map::Small(q) => q.into_iter().for_each(|(k, v)| f(k, v)),
        L1Map::Large(t) => t.into_iter().for_each(|(k, v)| f(k, v)),
    }
}
#[no_mangle]
pub fn roots() {
    black_box(std::ptr::drop_in_place::<[(Address, Timeout)]> as *const ());
    black_box(same::<Address, Signature> as fn(_, _));
}
