use std::{collections::VecDeque, hint::black_box};
use vote_ordering::action::VoteGlobalAction as Vote;

type Row = (Vote, [u64; 8]);
const _: () = assert!(size_of::<Row>() == 304 && size_of::<Vote>() == 240);

#[inline(never)]
pub fn locate(queue: &VecDeque<Row>, query: &Vote) -> Result<usize, usize> {
    queue.binary_search_by(|(stored, _)| stored.cmp(query))
}

fn main() {
    black_box(locate as fn(&VecDeque<Row>, &Vote) -> Result<usize, usize>);
    vote_ordering::keep();
}
