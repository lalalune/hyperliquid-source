//! RE-010 probe for clearing a global vote round at #115 0x2420b60.
#![forbid(unsafe_code)]
use support::{Group, Members, CHAIN_THREE, OTHER_CHAINS};

pub struct Votes([u64; 9]);

impl Votes {
    /// Opaque stand-in for the removal at 0x28abef0.
    #[inline(never)]
    #[track_caller]
    fn remove(&mut self, group: &Group) -> Option<Members> {
        std::hint::black_box((self, group, std::panic::Location::caller()));
        std::hint::black_box(None)
    }
}

#[inline(never)]
pub fn clear_round(chain: u8, votes: &mut Votes) {
    let members = if chain == 3 {
        CHAIN_THREE.members.clone()
    } else {
        OTHER_CHAINS.members.clone()
    };
    votes.remove(&Group { members, threshold: 0, other: 0 });
}

/// The target has a second call to the removal, at line 974. One caller would
/// let LLVM drop the location argument.
#[inline(never)]
pub fn apply(votes: &mut Votes, group: &Group) {
    votes.remove(group);
}

fn main() {
    let keep: fn(u8, &mut Votes) = clear_round;
    std::hint::black_box(keep);
    std::hint::black_box(apply as fn(&mut Votes, &Group));
}
