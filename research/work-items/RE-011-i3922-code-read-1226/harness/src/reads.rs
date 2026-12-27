//! The read behind eth_getCode. Its `scope` closure is the compared function.
use crate::{lock::*, model::State};
use alloy_primitives::{Address, Bytes};

/// The code of an account without its padding; empty when there is none.
#[inline(never)]
pub fn code(id: &Id, lock: &Lock<State>, user: &Address, site: &Site) -> Bytes {
    lock.read(
        id,
        move |s: &State| {
            let db = &s.chain.db;
            db.code(db.account(user)).map(|c| c.original_bytes()).unwrap_or_default()
        },
        site,
    )
}
