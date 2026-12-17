#[cfg(monolith)]
mod table_lib;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    table_lib::tables();
}
