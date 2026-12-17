//! Quorum certificate validation from node #115 `node/src/consensus/types.rs`.
//!
//! Signature verification, certificate formatting and the consumers that hold
//! the error type are boundaries. Their bodies are not part of this unit.
use hardfork::{Hardfork, Round};
use std::alloc::{GlobalAlloc, Layout};
use std::cell::UnsafeCell;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::fmt;

/// Sized jemalloc entry points, as imported by the node. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => malloc(layout.size()),
            flags => mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

pub type Address = [u8; 20];

/// Insertion-ordered ring for few entries, tree for many.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Small(entries) => entries.next().map(|(k, v)| (k, v)),
            Iter::Large(entries) => entries.next(),
        }
    }
}

impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            L1Map::Small(entries) => entries.len(),
            L1Map::Large(entries) => entries.len(),
        }
    }
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Small(entries) => Iter::Small(entries.iter()),
            L1Map::Large(entries) => Iter::Large(entries.iter()),
        }
    }
}

impl<K, V> Default for L1Map<K, V> {
    #[inline]
    fn default() -> Self {
        L1Map::Small(VecDeque::new())
    }
}

impl<K: PartialEq, V: PartialEq> PartialEq for L1Map<K, V> {
    #[inline(never)]
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hash(pub [u8; 32]);

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BlockHash(pub Hash);

impl BlockHash {
    pub const ZERO: BlockHash = BlockHash(Hash([0; 32]));
}

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CommittedRound(pub Round);

#[derive(PartialEq)]
pub struct Qc {
    pub hardfork: Hardfork,
    pub round: Round,
    pub certified_parent_round: Round,
    pub committed_round: CommittedRound,
    pub block_hash: BlockHash,
    pub signatures: L1Map<Address, Signature>,
}

/// Only the hardfork is used here. The eighty bytes before it stay unnamed.
#[repr(C)]
pub struct Context {
    unknown: UnsafeCell<[u64; 10]>,
    pub hardfork: Hardfork,
}

/// Error cases reached by certificate validation, with their #115 tags. The
/// remaining cases model only which payloads own strings and the total size.
#[repr(u8)]
pub enum ConsensusError {
    HardforkMismatch { observed: Hardfork, current: Hardfork } = 0,
    BeforeHardfork = 5,
    InvalidInitialQc = 6,
    TwoStrings(String, String) = 0x10,
    String13(String) = 0x13,
    String20(String) = 0x20,
    Wide([u64; 8]) = 0x21,
    RoundOrder {
        round: Round,
        certified_parent_round: Round,
        committed_round: CommittedRound,
    } = 0x2d,
}

extern "Rust" {
    fn qc_verify_signatures(qc: &Qc, ctx: &Context) -> Result<(), ConsensusError>;
    fn qc_fmt(qc: &Qc, f: &mut fmt::Formatter<'_>) -> fmt::Result;
}

impl fmt::Debug for Qc {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unsafe { qc_fmt(self, f) }
    }
}

impl Qc {
    /// Local in the node (0x595f880), so the call must not go through the GOT.
    #[inline(never)]
    fn verify_signatures(&self, ctx: &Context) -> Result<(), ConsensusError> {
        unsafe { qc_verify_signatures(self, ctx) }
    }

    /// The certificate a hardfork starts from: every round is the fork round.
    #[inline]
    fn initial(hardfork: Hardfork) -> Self {
        Qc {
            hardfork,
            round: hardfork.round,
            certified_parent_round: hardfork.round,
            committed_round: CommittedRound(hardfork.round),
            block_hash: BlockHash::ZERO,
            signatures: L1Map::default(),
        }
    }

    #[inline]
    fn is_initial(&self) -> bool {
        *self == Qc::initial(self.hardfork)
    }

    pub fn validate(&self, ctx: &Context) -> Result<(), ConsensusError> {
        if self.hardfork != ctx.hardfork {
            let err: ConsensusError = ConsensusError::HardforkMismatch {
                observed: self.hardfork,
                current: ctx.hardfork,
            }
            .into();
            if self.hardfork.version > ctx.hardfork.version {
                let signed = self.verify_signatures(ctx).is_ok();
                if signed {
                    let current = ctx.hardfork;
                    panic!(
                        "observed qc for newer hardfork, crashing. current={:?}, observed={:?}, qc={:?}",
                        current, self.hardfork, self
                    )
                }
            }
            return Err(err);
        }
        if self.round < self.hardfork.round {
            return Err(ConsensusError::BeforeHardfork);
        }
        if self.round == self.hardfork.round {
            if !self.is_initial() {
                return Err(ConsensusError::InvalidInitialQc);
            }
            return Ok(());
        }
        let (round, certified_parent_round, committed_round) =
            (self.round, self.certified_parent_round, self.committed_round);
        match (
            self.hardfork.round <= committed_round.0,
            committed_round.0 <= certified_parent_round,
            certified_parent_round < round,
        ) {
            (true, true, true) => self.verify_signatures(ctx),
            _ => Err(ConsensusError::RoundOrder { round, certified_parent_round, committed_round }),
        }
    }
}
