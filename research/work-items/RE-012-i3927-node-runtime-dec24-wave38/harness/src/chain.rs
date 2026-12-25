//! Verify a run of consecutive signed blocks.
use crate::check::{digest, verify, Message};
use base::*;

pub fn verify_chain(blocks: Vec<Signed>, first: u64, keys: &Keys) -> Result<Vec<Verified>, Error> {
    if blocks.is_empty() {
        return Err(Error::Empty);
    }
    let count = blocks.len();
    let mut verified = Vec::with_capacity(count);
    let mut round = first;
    let mut parent = None;
    for (i, block) in blocks.into_iter().enumerate() {
        let block = verify(block, &Context { round, parent, last: i.saturating_add(1) == count, keys })?;
        (round, parent) = successor(&block.block);
        verified.push(block);
    }
    Ok(verified)
}

/// What the next block must have: its round and the hash of this block.
#[inline]
fn successor(block: &Block) -> (u64, Option<[u8; 32]>) {
    (block.round().saturating_add(1), Some(hash_of(block)))
}

#[inline]
fn hash_of(block: &Block) -> [u8; 32] {
    digest(&Message::Block(block))
}
