#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(n32::m1::first_64a as *const ());
    black_box(n32::m1::pf_64a_ptr() as *const ());
    black_box(n32::m1::drop_kv1 as *const ());
    black_box(n32::m1::drop_kv2 as *const ());
    black_box(n32::m1::drop_bm64_1 as *const ());
    black_box(n32::m1::drop_bm64_2 as *const ());
    black_box(n32::m2::other_64a as *const ());
    black_box(n32::m3::fn_ptr_64a() as *const ());
    black_box(node::maps::pf::first as *const ());
    black_box(node::maps::pf::pf_ptr() as *const ());
    black_box(node::maps::other as *const ());
    black_box(node::maps::caller2 as *const ());
    black_box(node::maps::pop_ptr() as *const ());
    black_box(node::maps::drop_v24_it1 as *const ());
    black_box(node::maps::drop_v24_it2 as *const ());
    black_box(node::maps::drop_it1 as *const ());
    black_box(node::maps::drop_it2 as *const ());
    black_box(node::maps::rm::rm_bm as *const ());
    black_box(node::maps::rm::rm_l1 as *const ());
    black_box(node::maps::rm::rm_ptr() as *const ());
    black_box(node::maps::rm::rm_bm_ptr() as *const ());
}
