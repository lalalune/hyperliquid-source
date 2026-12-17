#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let s: &mut hl_ad_l1::sb::Sc = std::hint::black_box(None).unwrap();
    hl_ad_l1::sb::anchor_sb(s);
}
