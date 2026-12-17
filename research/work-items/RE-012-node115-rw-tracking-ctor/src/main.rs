#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let name = std::hint::black_box("lock");
    boundary::keep(Some(model::Tracking::new(name)));
}
