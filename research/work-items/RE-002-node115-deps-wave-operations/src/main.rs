#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    for a in std::env::args() { println!("{} {}", deps_operations::pack(a.as_bytes()), deps_operations::json(&a)); }
}
