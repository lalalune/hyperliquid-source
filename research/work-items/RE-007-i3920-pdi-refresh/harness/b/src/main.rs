use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(pr_dex::has2 as fn(&pr_ex::Other, u64) -> bool);
    black_box(pr_ex::Other::has as fn(&pr_ex::Other, u64) -> bool);
    black_box(pr_dex::refresh as fn(&mut pr_dex::St, pr_base::Address, u64, u64, u64));
    black_box(pr_dex::users as fn(&pr_dex::St, &[u64]) -> usize);
    black_box(pr_dex::other as fn(&mut pr_dex::St, pr_base::Address, u64, u64) -> u64);
}
