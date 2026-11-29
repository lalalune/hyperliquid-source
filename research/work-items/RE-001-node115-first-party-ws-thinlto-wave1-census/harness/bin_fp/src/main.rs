#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let raw = std::hint::black_box(b"{}");
    hl_node115_fp_wst_w1_lib::run_all(raw);
}
