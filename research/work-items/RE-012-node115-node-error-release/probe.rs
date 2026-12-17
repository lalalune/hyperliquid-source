//! Roots for the node error release comparison. Built with the release
//! default of 16 codegen units; nothing here is executed.
use error::{ConsensusError, NodeError};
use std::ptr::drop_in_place;
use std::task::Poll;

/// EVM key-value page rows: two owned byte slices each, 32 bytes.
pub type Rows = Vec<(Box<[u8]>, Box<[u8]>)>;

pub mod startup {
    use error::NodeError;

    #[inline(never)]
    #[no_mangle]
    pub fn non_validator_gossip_error(err: NodeError) -> ! {
        panic!("error loading gossip config for non-validator: {err}")
    }
}

// Taking each glue function's address keeps an out-of-line copy of it.
#[no_mangle]
pub static NODE_ERROR_GLUE: unsafe fn(*mut NodeError) = drop_in_place::<NodeError>;
#[no_mangle]
pub static CONSENSUS_ERROR_GLUE: unsafe fn(*mut ConsensusError) = drop_in_place::<ConsensusError>;
#[no_mangle]
pub static STRING_GLUE: unsafe fn(*mut String) = drop_in_place::<String>;

#[no_mangle]
pub static ROWS_GLUE: unsafe fn(*mut Rows) = drop_in_place::<Rows>;
#[no_mangle]
pub static ROWS_POLL_GLUE: unsafe fn(*mut Poll<Result<Rows, NodeError>>) =
    drop_in_place::<Poll<Result<Rows, NodeError>>>;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
