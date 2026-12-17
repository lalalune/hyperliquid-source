#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let t: &hl_tf_l1::tf::Toks = std::hint::black_box(None).unwrap();
    hl_tf_l1::tf::anchor_tf(t, std::hint::black_box(&[]));
}
