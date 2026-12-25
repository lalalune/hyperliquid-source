#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let v: &[hl_qa_l1::qa::Item] = std::hint::black_box(&[]);
    hl_qa_l1::qa::anchor_qa(v);
    std::hint::black_box(hl_qa_l1::spot_meta::anchor_spot as fn(&_, &_));
    std::hint::black_box(hl_qa_l1::perp_meta::anchor_summarize as fn(&_, &_));
}
