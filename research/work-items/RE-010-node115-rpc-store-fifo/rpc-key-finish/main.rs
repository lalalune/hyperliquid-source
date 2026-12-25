#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box((
        l::byte as *const (),
        l::wide as *const (),
        l::transaction as *const (),
        l::block as *const (),
        l::tx_row as *const (),
        l::block_row as *const (),
    ));
}
