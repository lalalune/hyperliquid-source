#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use std::collections::{BTreeMap, VecDeque};
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Hash([u8; 32]);
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct User([u8; 20]);
pub enum Choice {
    Yes,
    No,
    Abstain,
}
pub enum Category {
    Constitutional,
    Electoral,
    Ecosystem,
    Accelerated,
}
pub struct Vote(pub Choice, pub u64);
pub enum Votes {
    Small(VecDeque<(User, Vote)>),
    Large(BTreeMap<User, Vote>),
}
pub struct Proposal {
    pub title: String,
    pub description: String,
    pub end: (std::num::NonZeroI32, u32, u32),
    pub votes: Votes,
    pub proposer: User,
    pub quorum: u64,
    pub category: Category,
}
type Row = (Hash, Proposal);
#[inline(never)]
#[unsafe(no_mangle)]
pub fn anchor() {
    std::hint::black_box(
        BTreeMap::from_iter::<<VecDeque<Row> as IntoIterator>::IntoIter> as *const (),
    );

    {
        type Iter = std::collections::btree_map::IntoIter<User, Vote>;
        std::hint::black_box(Iter::next as *const ());
        std::hint::black_box(Iter::next_back as *const ());
        std::hint::black_box(std::ptr::drop_in_place::<Row> as *const ());
    }
}
