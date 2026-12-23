#[global_allocator]
static GLOBAL:tikv_jemallocator::Jemalloc=tikv_jemallocator::Jemalloc;
fn main() {
    let _ = std::hint::black_box(std::env::args());
    let _ = std::hint::black_box(std::process::Command::spawn as fn(&mut _) -> _);
}
