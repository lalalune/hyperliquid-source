//! Monomorphize the runtime writer with synthetic nested types.
use node_runtime::stream_msg::{ReplicaMessage, SharedStreamMsg};

#[unsafe(no_mangle)]
pub fn replica(input: &ReplicaMessage<u64, Vec<u64>>) -> SharedStreamMsg {
    SharedStreamMsg::encode_replica(input)
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Require a distinct std::io::Error drop target, as in the producer's
// rmp_serde::encode::Error cleanup path.
#[unsafe(no_mangle)]
pub fn io_error(input: std::io::Error) -> Box<dyn std::fmt::Debug> {
    Box::new(input)
}
