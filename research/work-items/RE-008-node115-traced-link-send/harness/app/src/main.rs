#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn main() {
    net::keep()
}
