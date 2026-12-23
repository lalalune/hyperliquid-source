//! Clearinghouse lookup used by the history recorder. Lines are padded so the
//! unwrap sits on the node 115 Location l1/src/dex_registry/clearinghouses.rs:11:29.
use crate::events::{Ctx, L1Err};




#[inline]
pub fn first(ctxs: &[Ctx]) -> &Ctx {
    ctxs.first().ok_or(L1Err::NoContext)
                           .unwrap()
}
