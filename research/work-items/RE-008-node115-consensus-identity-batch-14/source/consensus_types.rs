//! Signer set construction for quorum certificates from node #115
//! `node/src/consensus/types.rs`, with the signature checks of batch 13.
//!
//! The stake lookup, quorum test and vote signature check are boundaries. Their
//! bodies are not part of this unit.
use hardfork::{Hardfork, Round};
use std::alloc::{GlobalAlloc, Layout};
use std::cell::UnsafeCell;
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};

/// Sized jemalloc entry points under their prefixed names. The names matter: the
/// compiler knows what plain `malloc` may touch and would reorder key copies. Alignments of at most
/// sixteen bytes that do not exceed the size need no flags.
struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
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
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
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

pub struct Iter<'a, K, V> {
    entries: Entries<'a, K, V>,
}

enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

/// The node keeps this tree step out of line at 0x513b200.
#[inline(never)]
fn next_large<'a, K, V>(entries: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    entries.next()
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(entries) => entries.next().map(|(k, v)| (k, v)),
            Entries::Large(entries) => next_large(entries),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Entries::Small(entries) => entries.size_hint(),
            Entries::Large(entries) => entries.size_hint(),
        }
    }
}

impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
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
    pub fn iter(&self) -> Iter<'_, K, V> {
        Iter {
            entries: match self {
                L1Map::Small(entries) => Entries::Small(entries.iter()),
                L1Map::Large(entries) => Entries::Large(entries.iter()),
            },
        }
    }
    #[inline]
    pub fn keys(&self) -> impl Iterator<Item = &K> + '_ {
        self.iter().map(|(key, _)| key)
    }
}

impl<K: Clone, V> L1Map<K, V> {
    pub fn cloned_keys(&self) -> impl Iterator<Item = K> + '_ {
        self.keys().cloned()
    }
}

impl<K: Ord, V> L1Map<K, V> {
    /// The ring is kept sorted by key.
    #[inline]
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            L1Map::Small(entries) => entries.binary_search_by(|entry| entry.0.cmp(key)).is_ok(),
            L1Map::Large(entries) => entries.contains_key(key),
        }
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

/// The fields signed by each validator.
pub struct Vote {
    pub validator: Address,
    pub hardfork: Hardfork,
    pub round: Round,
    pub certified_parent_round: Round,
    pub committed_round: CommittedRound,
    pub block_hash: BlockHash,
}

pub struct TimeoutPayload {
    pub hardfork: Hardfork,
    pub certificate_round: u64,
    pub round: u64,
    pub validator: Address,
}

/// Five signing payloads. Only the vote case is built here.
pub enum SigningPayload<'a> {
    Block(&'a u8),
    Vote(&'a Vote),
    Timeout(Box<TimeoutPayload>),
    Status(&'a u8),
    Peer(&'a u8),
}

/// Error cases of certificate validation, with their #115 tags. The
/// remaining cases model only which payloads own strings and the total size.
#[repr(u8)]
pub enum ConsensusError {
    HardforkMismatch { observed: Hardfork, current: Hardfork } = 0,
    InvalidVote = 2,
    UnknownValidator(Address) = 0x2c,
    BeforeHardfork = 5,
    InvalidInitialQc = 6,
    NoQuorum = 7,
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

pub type Stakes = L1Map<Address, u64>;

extern "Rust" {
    fn stakes_for<'a>(ctx: &'a Context, round: CommittedRound) -> Result<&'a Stakes, ConsensusError>;
    fn has_quorum(ctx: &Context, stakes: &Stakes, signers: &BTreeSet<Address>) -> bool;
    fn verify_signature(payload: &SigningPayload<'_>, signer: &Address, signature: &Signature, stakes: &Stakes) -> bool;
}

/// The set of signing validators, or the first one without stake. The semantics
/// follow 0x4e00160, but this body does not match it yet.
#[inline(never)]
fn collect_signers(stakes: &Stakes, qc: &Qc) -> Result<BTreeSet<Address>, ConsensusError> {
    for validator in qc.signatures.keys().cloned() {
        if !stakes.contains_key(&validator) {
            return Err(ConsensusError::UnknownValidator(validator));
        }
    }
    Ok(qc.signatures.cloned_keys().collect())
}

impl Qc {
    /// Every signer must hold stake, the signers must reach quorum, and each
    /// signature must cover this certificate's vote for its own validator.
    #[inline(never)]
    pub fn verify_signatures(&self, ctx: &Context) -> Result<(), ConsensusError> {
        let stakes = unsafe { stakes_for(ctx, self.committed_round) }?;
        let signers = collect_signers(stakes, self)?;
        let round = self.round;
        if !unsafe { has_quorum(ctx, stakes, &signers) } {
            return Err(ConsensusError::NoQuorum);
        }
        for (&validator, signature) in self.signatures.iter() {
            let valid = unsafe {
                verify_signature(
                    &SigningPayload::Vote(&Vote {
                        validator,
                        hardfork: self.hardfork,
                        round,
                        certified_parent_round: self.certified_parent_round,
                        committed_round: self.committed_round,
                        block_hash: self.block_hash,
                    }),
                    &validator,
                    signature,
                    stakes,
                )
            };
            if !valid {
                return Err(ConsensusError::InvalidVote);
            }
        }
        Ok(())
    }
}

/// Other users of the same types. They keep the shared helpers out of line and
/// their size and alignment arguments general, as the node's own users do.
#[no_mangle]
pub fn use_verify(qc: &Qc, ctx: &Context) -> Result<(), ConsensusError> {
    qc.verify_signatures(ctx)
}
#[no_mangle]
pub fn use_signers(signers: BTreeSet<Address>, out: &mut Vec<Address>) {
    for signer in signers {
        out.push(signer);
    }
}
#[no_mangle]
pub fn use_equality(a: &L1Map<Address, Signature>, b: &L1Map<Address, Signature>) -> bool {
    a == b
}
#[no_mangle]
pub fn use_entry_equality(a: &L1Map<Address, Signature>, b: &L1Map<Address, Signature>) -> bool {
    a.iter().eq(b.iter())
}
#[no_mangle]
pub fn use_signer_set(map: &L1Map<Address, Signature>) -> BTreeSet<Address> {
    map.cloned_keys().collect()
}
#[no_mangle]
pub fn use_signer_sets(map: &L1Map<Address, Signature>, out: &mut Vec<BTreeSet<Address>>) {
    out.push(map.cloned_keys().collect());
}
#[no_mangle]
pub fn use_signer_list(map: &L1Map<Address, Signature>) -> Vec<Address> {
    map.cloned_keys().collect()
}
#[no_mangle]
pub fn use_signer_lists(map: &L1Map<Address, Signature>, out: &mut Vec<Vec<Address>>) {
    out.push(map.cloned_keys().collect());
}
#[no_mangle]
pub fn use_stakes(stakes: &Stakes, a: &Address, b: &Address) -> bool {
    stakes.contains_key(a) && stakes.contains_key(b)
}
#[no_mangle]
pub fn use_growth(a: &mut Vec<u64>, b: &mut Vec<u16>, n: usize) {
    a.reserve(n);
    b.reserve(n);
}
