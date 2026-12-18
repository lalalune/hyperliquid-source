#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn render(path: &str) -> Result<String, shlex::QuoteError> {
    let args = ["wc", "-l", path];
    shlex::try_join(args.iter().copied().filter(|s| !s.trim().is_empty()))
}
fn main() {
    std::hint::black_box(render as *const ());
}
