#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let b: &hl_br_l1::br::Book = std::hint::black_box(None).unwrap();
    let m: &hl_br_l1::br::Meta = std::hint::black_box(None).unwrap();
    hl_br_l1::br::anchor_br(b, m);
}
