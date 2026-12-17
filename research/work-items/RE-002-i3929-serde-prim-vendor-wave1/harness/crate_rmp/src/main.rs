#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let raw = std::hint::black_box(&b"{}"[..]);
    hl_i3929_spw1_rmp::exercise_all(raw);
}
