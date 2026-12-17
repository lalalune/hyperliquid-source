#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let m: &hl_bv_l1::bv::Meta = std::hint::black_box(None).unwrap();
    let s: &hl_bv_l1::bv::St = std::hint::black_box(None).unwrap();
    hl_bv_l1::bv::anchor_bv(m, s);
}
