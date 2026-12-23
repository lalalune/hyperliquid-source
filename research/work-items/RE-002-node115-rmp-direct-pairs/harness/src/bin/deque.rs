//! The maps written through one of two iterator forms (see maps.rs).
#[path = "../deque.rs"]
mod iter;
#[path = "../maps.rs"]
mod maps;
#[path = "../rows.rs"]
mod rows;
#[path = "../vals.rs"]
mod vals;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    println!("{}", rows::run());
}
