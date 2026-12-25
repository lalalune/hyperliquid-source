// MIT. Compiler users only. Collect object files before final linkage.
#![forbid(unsafe_code)]

use std::{collections::BTreeSet, fmt::Display, hint::black_box};

#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

mod liner {
    include!("../../../src/node115-base/src/liner.rs");
    include!("../RE-001-node115-foundation-liner/diagnostics.rs");
}

#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;

#[inline(never)]
fn sorted(lines: &str) -> BTreeSet<String> {
    lines.split('\n').map(str::to_owned).collect()
}

fn main() {
    liner::roots();
    black_box(sorted as fn(&str) -> BTreeSet<String>);
    black_box(<limited_display::LimitedDisplay<String> as Display>::fmt as *const ());
    black_box(<String as Display>::fmt as *const ());
    black_box(std::ptr::drop_in_place::<BTreeSet<String>> as *const ());
}
