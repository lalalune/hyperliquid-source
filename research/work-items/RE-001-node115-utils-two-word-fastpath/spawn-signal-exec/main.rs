// MIT. Compilation only.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let _ = std::process::Command::new(std::env::args_os().next().unwrap()).spawn();
}
