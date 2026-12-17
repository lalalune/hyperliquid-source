//! Voter types and callee boundary for 0x3686d90 and 0x36872c0.
//! The logic is bridge::hard_quorum. Nothing here is executed.
#![allow(dead_code)]
use bridge::hard_quorum::{HardVoter, QuorumRule, Voters};
use hard_quorum_policy::NoVoter;
use std::collections::BTreeSet;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Declared here because the target's panic text names this path without a
/// crate. The rule is the one of bridge::hard_quorum::NoVoter.
pub mod hard_quorum_policy {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum NoVoter {}
}
impl HardVoter for NoVoter {
    #[inline]
    fn is_quorum(_: &BTreeSet<Self>) -> bool {
        true
    }
}

/// Validator sets by epoch. The current epoch is at +0x58.
#[repr(C)]
pub struct Sets {
    head: [u64; 11],
    epoch: u64,
}
impl QuorumRule<[u8; 32]> for Sets {
    #[inline]
    fn is_quorum(&self, voters: &BTreeSet<[u8; 32]>) -> bool {
        weights::has_quorum(self, self.epoch, voters)
    }
}
/// Stands in for 0x36c7f70, which is matched elsewhere and can unwind. Its
/// address is taken below so that its signature stays fixed. Only the call
/// counts.
pub mod weights {
    #[inline(never)]
    pub fn has_quorum(sets: &super::Sets, epoch: u64, voters: &super::BTreeSet<[u8; 32]>) -> bool {
        let (head, epoch, count) = std::hint::black_box((sets.head[0], epoch, voters.len()));
        assert_ne!(head, epoch);
        count > 3
    }
}

/// Stored per voter: 72 bytes in the signature tracker, nothing in the other.
pub struct Signature([u64; 9]);
type Check<S> = fn(&Voters<[u8; 32], NoVoter, S>, &Sets) -> bool;
/// The instances themselves, without a wrapper.
#[no_mangle]
pub static CHECK_SIGNATURES: Check<Signature> = Voters::has_quorum;
#[no_mangle]
pub static CHECK_VOTES: Check<()> = Voters::has_quorum;
#[no_mangle]
pub static WEIGHTS: fn(&Sets, u64, &BTreeSet<[u8; 32]>) -> bool = weights::has_quorum;
