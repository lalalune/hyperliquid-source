//! Instantiate the node #115 table using the same dependencies as the name lookup.
use node115_base::lock_id::order::{self, Conflict, Edges, Site};
use parking_lot::RwLock;
use rustc_hash::FxBuildHasher;
use std::sync::LazyLock;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
static EDGES: LazyLock<RwLock<Edges<FxBuildHasher>>> = LazyLock::new(Default::default);

#[inline(never)]
pub fn observe(a: &Site, b: &Site) -> Option<Conflict> {
    order::observe(a, b, || EDGES.read(), || EDGES.write())
}
