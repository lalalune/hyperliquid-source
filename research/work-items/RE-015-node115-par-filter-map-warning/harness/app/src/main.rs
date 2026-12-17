#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    pfm::set_flag(std::hint::black_box(true));
    pfm::check_par_filter_map_res(std::hint::black_box(1), std::hint::black_box(2));
}
