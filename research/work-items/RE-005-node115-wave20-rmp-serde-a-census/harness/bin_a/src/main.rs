#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let raw = std::hint::black_box(b"\x90");
    hl_w20_rsa_lib::run_all(raw);
}
