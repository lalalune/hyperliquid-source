//! Keeps the readers of `state_shell` in a linked program; it is compiled and never run.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 {
        state_shell::run(a[1].as_bytes());
    }
}
