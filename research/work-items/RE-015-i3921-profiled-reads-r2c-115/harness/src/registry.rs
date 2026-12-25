//! Accessors of the chain in a module, and so a codegen unit, of their own.
use crate::model::*;
use sampler::{ActionError, Address, Summary};
use std::hint::black_box;

pub fn seconds(pairs: &Pairs) -> Vec<Side> {
    pairs.rows.iter().map(|r| r.second).collect()
}

/// The summary of one row, or nothing when the row is absent.
#[inline]
pub fn row(chain: &Chain, dex: &Dex) -> Option<Summary> {
    if dex.present.is_none() {
        return None;
    }
    sampler::summary(
        dex.id,
        dex,
        &chain.contexts.get(dex.context).ok_or(ActionError::Unknown).unwrap().inner,
    )
}
pub fn row_count(chain: &Chain) -> usize {
    chain.dexs.iter().map(|dex| row(chain, dex)).collect::<Vec<_>>().len()
}

pub fn answer(chain: &Chain, request: &Request, user: Address) -> Result<String, ActionError> {
    answer_by(chain, request, &user)
}
/// Placeholder. It keeps the request but no reference to the user.
#[inline(never)]
pub fn answer_by(chain: &Chain, request: &Request, user: &Address) -> Result<String, ActionError> {
    let index = black_box(3usize);
    black_box((chain as *const Chain as usize, request, user[index], user[index / 2]));
    assert!(black_box(true));
    black_box(None).unwrap()
}
