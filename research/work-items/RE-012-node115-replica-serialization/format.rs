//! Standalone rmp-serde dependency probe. Isolate the encode error's Debug
//! implementation using already formatted values and the same named map.
#[derive(serde::Serialize)]
pub struct Record {
    abci_block: Block,
    resps: Option<Vec<u64>>,
    height: u64,
}

#[derive(serde::Serialize)]
struct Block {
    time: String,
    signed_action_bundles: Vec<u64>,
    round: u64,
    parent_round: u64,
    hardfork: Hardfork,
    proposer: String,
}

#[derive(serde::Serialize)]
struct Hardfork {
    version: u64,
    round: u64,
}

#[unsafe(no_mangle)]
pub fn check(input: &Record) -> Vec<u8> {
    rmp_serde::to_vec_named(input).unwrap()
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Require a distinct std::io::Error drop target, as in the producer's
// rmp_serde::encode::Error cleanup path.
#[unsafe(no_mangle)]
pub fn io_error(input: std::io::Error) -> Box<dyn std::fmt::Debug> {
    Box::new(input)
}
