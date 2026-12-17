//! A user's own orders on the crossing part of a book.
use crate::level::LevelView;
use std::iter::Peekable;

/// Take the next level and record the user's own orders on it.
#[inline(never)]
pub(crate) fn take_level<I: Iterator<Item = LevelView>>(it: &mut Peekable<I>, asset: usize, own: &mut Vec<(usize, u64)>) -> Option<LevelView> {
    let v = it.next()?;
    for oid in &v.own {
        own.push((asset, *oid));
    }
    Some(v)
}
