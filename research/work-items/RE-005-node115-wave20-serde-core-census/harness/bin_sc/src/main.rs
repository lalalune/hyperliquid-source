#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let raw: &[u8] = std::hint::black_box(&[0x90u8]);
    hl_node115_w20_sc_lib::run_all(raw);
}
