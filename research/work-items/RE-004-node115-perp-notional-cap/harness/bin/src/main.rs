#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let m: &hl_pn_l1::pn::Meta = std::hint::black_box(None).unwrap();
    let u: &Option<hl_pn_l1::pn::Address> = std::hint::black_box(None).unwrap();
    hl_pn_l1::pn::anchor_pn(m, u);
}
