#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn report(text: String) -> anyhow::Error {
    anyhow::anyhow!(text)
}

fn main() {
    std::hint::black_box([report as *const ()]);
}
