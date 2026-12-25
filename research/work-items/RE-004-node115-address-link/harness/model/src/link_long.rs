//! The link function for the long state.
use crate::err::L1Err;
use crate::evm::{account, KECCAK_EMPTY};
use crate::l1_map::{Entry, L1Map};
use crate::state::{Link, Request, LongState};

link_body!(LongState, crate::state::check_long);
