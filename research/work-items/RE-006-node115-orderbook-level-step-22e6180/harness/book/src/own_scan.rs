//! Recording a user's own orders while walking the levels of one book side.
use crate::level::LevelView;
use crate::order::{flip, Book, User};
use crate::walk::UserLevels;
use hl_re006_ob_ext::Side;
use std::iter::Peekable;
use std::num::NonZeroU64;

/// Take the next level and record the user's own orders on it as `(asset, order id)`.
#[inline(never)]
fn take_level<I: Iterator<Item = LevelView>>(it: &mut Peekable<I>, asset: usize, own: &mut Vec<(usize, u64)>) -> Option<LevelView> {
    let v = it.next()?;
    for oid in &v.own {
        own.push((asset, *oid));
    }
    Some(LevelView { sum: v.sum, own: v.own })
}
/// Stand-in for the caller `0x22e8390`; only the types and the two direct calls are modelled.
#[inline(never)]
pub fn scan(book: &Book, user: &User, side: Side, asset: usize, limit: NonZeroU64, own: &mut Vec<(usize, u64)>) -> u64 {
    let mut it: Peekable<UserLevels> = book.user_levels(flip(side), *user).peekable();
    let mut n = 0u64;
    while it.peek().is_some_and(|v| v.px <= limit) {
        if let Some(v) = take_level(&mut it, asset, own) { n ^= v.others_sz; }
    }
    if let Some(v) = take_level(&mut it, asset, own) { n ^= v.own_sz; }
    n
}
