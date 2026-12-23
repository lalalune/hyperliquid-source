#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn prefix(input: &[u8]) -> anyhow::Result<usize> {
    Ok(lz4_flex::block::uncompressed_size(input)?.0)
}

fn main() {
    std::hint::black_box(prefix as *const ());
}
