#![allow(dead_code)]
use l1::*;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(l1::users_sets::swap_one as fn(&mut std::collections::BTreeMap<User, ()>, User) -> Option<()>);
    std::hint::black_box(l1::users_sets::add_all as fn(&mut std::collections::BTreeMap<User, ()>, &[User]));
    std::hint::black_box(l1::users_sets::add_one as fn(&mut std::collections::BTreeMap<User, ()>, User) -> bool);
    #[cfg(not(no_sinks))]
    {
        type B = std::collections::BTreeMap<u64, Move>;
        std::hint::black_box(l1::sinks::keys_sum as fn(B) -> u64);
        std::hint::black_box(l1::sinks::first_w as fn(B) -> u64);
        std::hint::black_box(l1::sinks::count_big as fn(B, u64) -> usize);
    }
    type M = L1Map<u64, Move>;
    std::hint::black_box(l1::mark_a as fn(&mut StA, &User, M, M, M) -> Result<(), E>);
    std::hint::black_box(l1::mark_b as fn(&mut StB, &User, M, M, M) -> Result<(), E>);
}
