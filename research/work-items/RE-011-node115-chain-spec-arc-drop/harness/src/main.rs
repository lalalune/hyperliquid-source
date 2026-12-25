// MIT. Node #115 0x4357650: drop glue of `ArcInner<ChainSpec>`, used when `Arc::new` unwinds.
// Compiled and compared, never run: every `_rjem_*` symbol stays undefined.
mod jem_shim;
mod types;

use std::hint::black_box;
use std::sync::Arc;
use types::ChainSpec;

#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

// Three callers keep the glue out of line. They never drop a `ChainSpec` directly, which would
// leave the glue of `ChainSpec` out of line instead.
#[inline(never)]
fn share_a(build: fn() -> ChainSpec) -> *const ChainSpec {
    Arc::into_raw(Arc::new(build()))
}
#[inline(never)]
fn share_b(build: fn() -> ChainSpec, n: &mut u64) -> *const ChainSpec {
    *n += 1;
    let spec = Arc::into_raw(Arc::new(build()));
    *n += 1;
    spec
}
#[inline(never)]
fn share_c(build: fn(u8) -> ChainSpec, n: u8) -> *const ChainSpec {
    Arc::into_raw(Arc::new(build(n)))
}

fn main() {
    black_box(share_a as *const ());
    black_box(share_b as *const ());
    black_box(share_c as *const ());
}
