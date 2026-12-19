use keys::{L1Map, User};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn exercise<'a, T: serde::Deserialize<'a>>(b: &'a [u8]) {
    let _ = std::hint::black_box(rmp_serde::from_slice::<L1Map<User, T>>(b));
}
fn main() {
    use std::hint::black_box as keep;
    keep(<rmp_serde::decode::Error as serde::de::Error>::custom::<&str> as *const ());
    keep(std::ptr::drop_in_place::<Vec<keys::small::Row>> as *const ());
    keep(std::ptr::drop_in_place::<Vec<keys::medium::Row>> as *const ());
    keep(std::ptr::drop_in_place::<Vec<keys::large::Row>> as *const ());
    fn retain<T>() {
        type It<T> = std::collections::btree_map::IntoIter<u64, T>;
        keep(It::<T>::next as *const ());
        keep(It::<T>::next_back as *const ());
    }
    retain::<[u64; 11]>();
    retain::<[u64; 13]>();
    retain::<u64>();
    let b = std::hint::black_box(&[] as &[u8]);
    exercise::<L1Map<u64, [u64; 11]>>(b);
    exercise::<L1Map<u64, [u64; 13]>>(b);
    exercise::<L1Map<u64, u64>>(b);
    exercise::<u64>(b);
}
