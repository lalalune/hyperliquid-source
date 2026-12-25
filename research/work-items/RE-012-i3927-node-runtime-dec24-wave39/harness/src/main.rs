//! Compiled and compared with node #115, never run.
mod jem_shim;

#[global_allocator]
static A: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    std::hint::black_box(home::follow as *const ());
    std::hint::black_box(home::open as *const ());
    std::hint::black_box(home::state as *const ());
    std::hint::black_box(net_utils::channel::Sender::<home::PeerView>::send as *const ());
}
