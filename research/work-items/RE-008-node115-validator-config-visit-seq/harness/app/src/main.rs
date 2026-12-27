//! Calls the reader, so that the visitor is compiled into this binary. Nothing here is run.
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn main() {
    std::hint::black_box(eth::read(std::hint::black_box(b"x")));
}
