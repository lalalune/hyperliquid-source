#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let m: &hl_te_l1::te::Meta = std::hint::black_box(None).unwrap();
    let c: &hl_te_l1::te::Ctx = std::hint::black_box(None).unwrap();
    hl_te_l1::te::anchor_te(m, c);
}
