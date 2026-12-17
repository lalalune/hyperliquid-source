#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    use global_constants::static_config::{scheduled_factor, scratch_name_pair};
    std::hint::black_box(scheduled_factor as fn() -> f64);
    std::hint::black_box(scratch_name_pair as fn() -> (u8, bool));
}
