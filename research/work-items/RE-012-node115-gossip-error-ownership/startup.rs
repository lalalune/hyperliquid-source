//! Panic root for the isolated ThinLTO cleanup comparison.
use error::NodeError;
#[inline(never)]
#[no_mangle]
pub fn non_validator_gossip_error(err: NodeError) -> ! {
    panic!("error loading gossip config for non-validator: {err}")
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
