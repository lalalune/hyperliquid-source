#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let b: &hl_sl_l1::sl::Book = std::hint::black_box(None).unwrap();
    let m: &hl_sl_l1::sl::Meta = std::hint::black_box(None).unwrap();
    hl_sl_l1::sl::anchor_sl(b, m);
    hl_sl_l1::sl::anchor_rec();
}
