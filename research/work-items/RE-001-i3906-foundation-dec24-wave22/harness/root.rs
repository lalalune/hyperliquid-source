//! Final crate: links the functions with thin LTO. Compiled, never run. MIT.
mod jem;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

fn probe(name: &str, task: base::lu::Work) {
    base::lu::thread_spawn_forever(name, task);
    base::lu::keep(name);
    base::lu::watch(name.to_owned(), black_box(metrics::TaskMonitor::new()));
    base::lu::start_once(name, Box::pin(std::future::ready(())));
    base::log::state::enable_log(black_box(None));
}

fn main() {
    black_box(probe as fn(&str, base::lu::Work));
    black_box(base::observer::liner::release as *const ());
}
