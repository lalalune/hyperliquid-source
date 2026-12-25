//! The link function for the short state.
use crate::err::L1Err;
use crate::evm::{account, KECCAK_EMPTY};
use crate::l1_map::{Entry, L1Map};
use crate::state::{Link, Request, ShortState};

link_body!(ShortState, crate::state::check_short);
