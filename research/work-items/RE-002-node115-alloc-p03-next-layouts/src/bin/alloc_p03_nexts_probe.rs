/// With the feature evr the allocator is declared here, in the binary, as in harness rsc6_enumvec_rv1.
#[cfg(feature = "evr")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    alloc_p03_nexts::keep();
}
