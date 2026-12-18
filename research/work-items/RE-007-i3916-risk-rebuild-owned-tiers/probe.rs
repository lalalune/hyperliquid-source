#![allow(dead_code)]
#[path = "../../../src/clearinghouse/src/margin_resolver.rs"]
pub mod margin_resolver;
#[path = "../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(
        margin_resolver::Resolved::into_owned
            as fn(margin_resolver::Resolved<'static>) -> margin_resolver::StoredTable,
    );
}
#[cfg(test)]
#[path = "ownership_tests.rs"]
mod ownership_tests;
