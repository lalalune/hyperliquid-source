//! Final crate of the thread monitor: links it with thin LTO. Compiled, never run. MIT.
#[path = "../../../../RE-001-i3906-foundation-dec24-wave9/harness/jem.rs"]
mod jem;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

#[no_mangle]
pub extern "C" fn probe(name: &str, task: base::lu::Work, other: base::lu::Work) {
    black_box(base::lu::thread_spawn_forever(name, task));
    black_box(base::lu::second_caller(name, other));
}

fn main() {
    black_box(probe as *const ());
}
