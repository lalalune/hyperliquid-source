use node::startup;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let f = std::hint::black_box(startup::last_applied_height as fn() -> _);
    let _ = std::hint::black_box(f());
    let g = std::hint::black_box(startup::other_errs as fn(u64, &str) -> _);
    let _ = std::hint::black_box(g(std::hint::black_box(2), "x"));
}
