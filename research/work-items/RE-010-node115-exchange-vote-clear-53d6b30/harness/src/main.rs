//! Clearing a passed vote round without thresholds, second copy at #115 0x53d6b30.
#![forbid(unsafe_code)]
use support::{Group, Members, CHAIN_THREE, OTHER_CHAINS};

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

pub struct Votes([u64; 9]);

impl Votes {
    /// Opaque stand-in for the removal at 0x5375fa0, which reads neither the group nor a location.
    #[inline(never)]
    fn finish(&mut self) -> Option<Members> {
        std::hint::black_box(self);
        std::hint::black_box(None)
    }
}

fn without_thresholds<R>(chain: u8, step: impl FnOnce(&Group) -> R) -> R {
    let members = if chain == 3 {
        CHAIN_THREE.members.clone()
    } else {
        OTHER_CHAINS.members.clone()
    };
    step(&Group { members, threshold: 0, other: 0 })
}

#[inline(never)]
pub fn clear_round(chain: u8, votes: &mut Votes) {
    without_thresholds(chain, |_group| {
        votes.finish();
    })
}

#[inline(never)]
pub fn finish_plain(votes: &mut Votes) {
    votes.finish();
}

fn main() {
    let keep: fn(u8, &mut Votes) = clear_round;
    std::hint::black_box(keep);
    std::hint::black_box(finish_plain as fn(&mut Votes));
}
