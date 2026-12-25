//! Final crate of the step observer: links it with thin LTO. Compiled, never run. MIT.
#[path = "../../../../RE-001-i3906-foundation-dec24-wave9/harness/jem.rs"]
mod jem;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

#[no_mangle]
pub extern "C" fn probe(steps: &[base::Step], scale: bool) {
    let mut map = base::l1_map::L1Map::Small(Default::default());
    for step in steps {
        black_box(base::observe(map.entry(*step), *step, scale));
        black_box(base::other(map.entry(*step), *step));
    }
}

fn main() {
    black_box(probe as *const ());
}
