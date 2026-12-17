#![feature(pattern)]
use std::str::pattern::{Searcher, StrSearcher};
#[no_mangle]
pub fn repeat(s: &mut StrSearcher) -> Option<usize> {
    Some(s.next_match()?.0 + s.next_match()?.1 + s.next_match()?.0 + s.next_match()?.1)
}
