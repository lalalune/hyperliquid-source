mod jem_abi;
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    oid_probe::io_error_users();
    for a in std::env::args() { println!("{} {}", oid_probe::pack(a.as_bytes()), oid_probe::json(&a)); }
}
