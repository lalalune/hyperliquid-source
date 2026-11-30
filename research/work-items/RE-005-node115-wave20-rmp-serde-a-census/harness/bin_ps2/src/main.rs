#![forbid(unsafe_code)]
//! Second pair-store configuration: same sources as `bin_ps` plus the heavier
//! value stand-ins (String- and u32-field structs). Kept in its own crate so its
//! code-generation-unit partitioning does not perturb `bin_ps`.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../bin_ps/src/pairstore.rs"]
mod pairstore;
#[path = "../../bin_ps/src/bulk.rs"]
mod bulk;
mod combos;

fn main() {
    pairstore::run_all();
    bulk::run_all();
    combos::run_all();
}
