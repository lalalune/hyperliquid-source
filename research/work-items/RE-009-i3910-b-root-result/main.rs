use node115_abci::abci_hash::ReductionNode;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<ReductionNode> as unsafe fn(*mut ReductionNode));
}
