//! Compiled and compared with node #115, never run.
mod chain;
mod check;
mod jem_shim;

#[global_allocator]
static A: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    if std::env::args().count() == 99 {
        return;
    }
    std::hint::black_box(base::append as fn(_, _));
    std::hint::black_box(chain::verify_chain as fn(_, _, _) -> _);
}
