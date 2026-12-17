#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    deps_requests::walk::all();
    for a in std::env::args() { println!("{} {}", deps_requests::pack(a.as_bytes()), deps_requests::json(&a) | deps_requests::info::json(&a) | deps_requests::other(&a)); }
}
