#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let t: &hl_ti_l1::ti::Toks = std::hint::black_box(None).unwrap();
    hl_ti_l1::ti::anchor_ti(t);
}
