//! Probe binary for RE-001-i11390-p01-base-probe. MIT.
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as b;

fn main() {
    b(base::p01::rows(b("[]")));
    if std::env::var_os("P01_IO").is_some() {
        base::p01::io_users(b(std::io::Error::other("a")), b(std::io::Error::other("b")));
    }
}
