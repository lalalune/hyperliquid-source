use assets_a_pdi_l1::pdi_collect::PdiCollectMeta;
use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let meta = PdiCollectMeta::new(black_box(2));
    black_box(black_box(&meta).collect(black_box(0), black_box(3)));
}
