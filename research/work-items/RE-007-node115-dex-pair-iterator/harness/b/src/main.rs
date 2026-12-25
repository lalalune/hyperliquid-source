use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(dex_pair::set_pair as fn(&mut dex_pair::St, dex_pair::Kind, f64, f64));
    black_box(dex_pair::set_full as fn(&mut dex_pair::FullState, dex_pair::Kind, f64, f64));
}
