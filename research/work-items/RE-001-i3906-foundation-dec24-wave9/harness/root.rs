//! Final crate: links the functions with thin LTO. Compiled, never run. MIT.
mod jem;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

macro_rules! listen {
    ($name:ident, $conn:ident) => {
        #[no_mangle]
        pub extern "C" fn $name(l: &$conn::Listener) {
            use $conn::*;
            l.listen_gossip(black_box(None).unwrap(), black_box(Side::In), black_box(Shared::default()), black_box(None), black_box(Request::Dead));
            l.listen_validator(black_box(None).unwrap(), black_box(Side::In), black_box(Shared::default()), black_box(None), black_box(Request::Dead));
            drop(black_box(Request::Dead));
            drop(black_box(None::<Stream>));
            drop(black_box(None::<Io>));
            drop(black_box(None::<Listener>));
            drop(black_box(Pair::None));
        }
    };
}
listen!(probe_listen, conn);
listen!(probe_listen_one, conn_one);

#[no_mangle]
pub extern "C" fn probe(name: &str, task: base::lu::Work) {
    base::lu::thread_spawn_forever(name, task);
    base::lu::keep(name);
    base::lu::start_once(name, Box::pin(std::future::ready(())));
    base::log::state::enable_log(black_box(None));
}
