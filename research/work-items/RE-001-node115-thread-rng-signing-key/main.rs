// Link probe (MIT): keeps the probe's instance reachable for the ThinLTO link. Never run.
use std::hint::black_box;

fn main() {
    black_box(nonzero::nonzero_instance as *const ());
}
