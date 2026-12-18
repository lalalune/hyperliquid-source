#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    use std::hint::black_box;
    #[cfg(owned)]
    black_box(anyhow::Error::msg as fn(String) -> anyhow::Error);
    #[cfg(borrowed)]
    black_box(anyhow::Error::msg as fn(&'static str) -> anyhow::Error);
    #[cfg(io)]
    black_box(anyhow::Error::new as fn(std::io::Error) -> anyhow::Error);
    #[cfg(capture)]
    black_box(std::mem::drop as fn(std::backtrace::Backtrace));
}
