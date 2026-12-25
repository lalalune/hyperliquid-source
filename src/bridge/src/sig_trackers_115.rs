//! Offline `#115` reconstruction of the Bridge Signature Tracker Pair:
//!
//! - **Entry A (`0x368b9d0`, `[0x368b9d0, 0x368c5ab)`, `3,035 B`)**:
//!   Epoch / validator-set finalization vote tracker (`Bridge2` member at
//!   `owner + 0x128`, reached from `0x3f0e920`), keyed by `u64` epoch with unit
//!   `()` voted value and a 64-byte `Option<(VoterSet1, VoterSet2)>` result.
//! - **Entry B (`0x368c5b0`, `[0x368c5b0, 0x368d379)`, `3,529 B`)**:
//!   Withdrawal finalization vote tracker (`Bridge2` member at `owner + 0xb8`,
//!   reached from `0x3f0eb10`), keyed by 32-byte [`BridgeRequestKey`] with
//!   32-byte voted hash `[u8; 32]` and a 96-byte
//!   `Option<(VoterSet1, VoterSet2, [u8; 32])>` result.
//!
//! Both FDEs are monomorphizations of the same generic
//! `l1/src/raw_signature_tracker.rs` update routine (sharing `Location`
//! `0x6468b38` = `l1/src/raw_signature_tracker.rs:231:9`, quorum wrapper
//! `0x36872c0`, voter-set insert `0x3cdf6b0`, missing-epoch diagnostic
//! `0x36dae30` with code `0x009b`, outstanding-vote bound `0x897`, and
//! post-loop key-sample threshold `len * 2 >= 0x899` / `len > 0x44c`).
//!
//! Independently authored from offline x86-64 emulation of `#115` in
//! `research/work-items/RE-011-i3917-bridge-sig-trackers-emulation-115`.

use std::collections::{BTreeMap, BTreeSet};

use crate::BridgeRequestKey;

/// Entry A (`0x368b9d0`) FDE start VA (`[0x368b9d0, 0x368c5ab)`, `3,035 B`).
pub const SIG_TRACKER_EPOCH_ENTRY_VA: u64 = 0x0368_b9d0;

/// Entry A (`0x368b9d0`) FDE half-open end VA.
pub const SIG_TRACKER_EPOCH_END_VA: u64 = 0x0368_c5ab;

/// Entry B (`0x368c5b0`) FDE start VA (`[0x368c5b0, 0x368d379)`, `3,529 B`).
pub const SIG_TRACKER_WITHDRAWAL_ENTRY_VA: u64 = 0x0368_c5b0;

/// Entry B (`0x368c5b0`) FDE half-open end VA.
pub const SIG_TRACKER_WITHDRAWAL_END_VA: u64 = 0x0368_d379;

/// Shared quorum wrapper FDE VA (`0x36872c0`, `[0x36872c0, 0x36874d1)`, `529 B`).
pub const SIG_TRACKER_QUORUM_WRAPPER_VA: u64 = 0x0368_72c0;

/// First qword written to the output buffer when no decision is produced:
/// `movabs $0x8000000000000000; lea 0x1(...), ...` (`0x368b9f8`/`0x368ba05` and
/// `0x368c5e1`/`0x368c5ef`).
pub const SIG_TRACKER_NO_DECISION_SENTINEL: u64 = 0x8000_0000_0000_0001;

/// Maximum outstanding votes permitted before admitting a new `(key, value)`
/// pair: `cmp $0x897, %rax; ja` at `0x368c023` (Entry A) and `0x368cc5c`
/// (Entry B).
pub const SIG_TRACKER_OUTSTANDING_VOTE_LIMIT: u64 = 0x0897;

/// Post-loop doubled-length comparison bound: `lea (%rax,%rax,1), %rdx;
/// cmp $0x899, %rdx; setb %dl` at `0x368c3da..0x368c3e5` (Entry A) and
/// `0x368d1b1..0x368d1bc` (Entry B). Sampling is skipped iff `len < 2^63` and
/// `2 * len < 0x899` (i.e. `len <= 0x44c` = `1,100`).
pub const SIG_TRACKER_POST_LOOP_DOUBLE_BOUND: u64 = 0x0899;

/// Maximum outer map length that skips the post-loop sample-10 collection
/// (`0x44c` = `1,100`; `1,101 * 2 = 2,202 >= 0x899`).
pub const SIG_TRACKER_POST_LOOP_MAX_LEN_NO_SAMPLE: u64 = 0x044c;

/// Maximum number of keys sampled in the post-loop collection (`movq $0xa` at
/// `0x368c4bc` and `0x368d275`).
pub const SIG_TRACKER_POST_LOOP_SAMPLE_LIMIT: usize = 10;

/// 16-bit diagnostic code passed to `0x36dae30` when `history[active_epoch]`
/// is absent (`movw $0x9b` at `0x368bab0` and `0x368c690`).
pub const SIG_TRACKER_MISSING_EPOCH_CODE: u16 = 0x009b;

/// Source line in `l1/src/raw_signature_tracker.rs` anchored by `Location`
/// `0x6468b38` (`l1/src/raw_signature_tracker.rs:231:9`), loaded at
/// `0x368c017` (Entry A) and `0x368cc50` (Entry B).
pub const SIG_TRACKER_LOCATION_LINE: u32 = 231;

/// Output buffer size in bytes for Entry A (`0x368b9d0`: two 32-byte voter-set
/// descriptors, unit value).
pub const SIG_TRACKER_EPOCH_RESULT_BYTES: usize = 64;

/// Output buffer size in bytes for Entry B (`0x368c5b0`: two 32-byte voter-set
/// descriptors plus 32-byte voted value).
pub const SIG_TRACKER_WITHDRAWAL_RESULT_BYTES: usize = 96;

/// 32-byte validator key stored in the first voter set (`Set1`).
pub type SigValidatorKey = [u8; 32];

/// 32-byte voted value used by Entry B (`0x368c5b0`).
pub type SigVotedValue = [u8; 32];

/// Per-key entry stored inside [`BridgeSigTracker`].
///
/// Matches the native entry layout:
/// - Entry A (`0x28` B): inner `SmallMap<(), (Set1, Set2)>` + 1-byte `decided`
///   niche (`0` = `Some(())`, `1` = `None`).
/// - Entry B (`0x48` B): inner `SmallMap<[u8; 32], (Set1, Set2)>` + 33-byte
///   `Option<[u8; 32]>` (`0` + value = `Some(v)`, `1` = `None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigTrackerEntry<V> {
    pub decided: Option<V>,
    pub votes: BTreeMap<V, BTreeSet<SigValidatorKey>>,
}

impl<V> Default for SigTrackerEntry<V> {
    fn default() -> Self {
        Self {
            decided: None,
            votes: BTreeMap::new(),
        }
    }
}

/// Authority interface representing the staking history (`R8` in `0x368b9d0`,
/// `R9` in `0x368c5b0`) and quorum check (`0x36872c0 -> 0x36c7f70`).
pub trait SigTrackerAuthority {
    /// Looks up `history[active_epoch]` (emitting `None` if the epoch is
    /// absent) and checks whether `voter` is a member of that epoch's 32-byte
    /// validator key map (`Some(true)` vs `Some(false)`).
    fn active_member(&self, voter: &SigValidatorKey) -> Option<bool>;

    /// Evaluates quorum for `voters` in `history[active_epoch]` (`0x36872c0`).
    fn has_quorum(&self, voters: &BTreeSet<SigValidatorKey>) -> bool;
}

/// Decision path taken by one invocation of `0x368b9d0` or `0x368c5b0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigTrackerStep<V> {
    /// Input voter tag byte `!= 1` (`0x368ba11`, `0x368c5fc`).
    MissingVoter,
    /// `history[active_epoch]` absent; emitted `0x009b` to `0x36dae30`.
    MissingEpoch,
    /// Voter key absent from active epoch snapshot.
    NotMember,
    /// Entry already decided a different value (Entry B SIMD `pcmpeqb` check
    /// at `0x368ca6b..0x368ca94`).
    ConflictsWithDecided,
    /// New `(key, value)` pair rejected because `outstanding_votes(voter) > 0x897`.
    OutstandingLimit(u64),
    /// Entry already decided this value; voter recorded without new decision.
    LateVote,
    /// Undecided set already had quorum before inserting `voter`; voter
    /// recorded without latching a decision (`0x368c106`, `0x368ce32`).
    AlreadyQuorate,
    /// Voter recorded; set still lacks quorum (`0x368c11b`, `0x368ce47`).
    Pending,
    /// False-to-true quorum crossing; decision latched and cloned voters
    /// (+ value) returned (`0x368c121`, `0x368ce4d`).
    Decided {
        voters: BTreeSet<SigValidatorKey>,
        value: V,
    },
}

impl<V> SigTrackerStep<V> {
    /// Returns the decided value if this call latched a decision.
    pub fn decision(&self) -> Option<&V> {
        match self {
            Self::Decided { value, .. } => Some(value),
            _ => None,
        }
    }

    /// Returns `true` when qword 0 of the native output buffer stays at
    /// [`SIG_TRACKER_NO_DECISION_SENTINEL`].
    pub const fn is_no_decision_sentinel(&self) -> bool {
        !matches!(self, Self::Decided { .. })
    }
}

/// Full observable result and side-effect summary of one `#115` signature
/// tracker update (`0x368b9d0` or `0x368c5b0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigTrackerOutcome<V> {
    pub step: SigTrackerStep<V>,
    /// Diagnostic codes emitted to `0x36dae30` (`[0x009b]` on `MissingEpoch`).
    pub missing_epoch_reports: Vec<u16>,
    /// Count returned by `0x4352850` / `0x4351f60` if the outstanding-vote
    /// scan ran (bypassed when `(key, value)` already existed).
    pub outstanding_checked: Option<u64>,
    /// Number of quorum wrapper calls (`0x36872c0`) performed (`0`, `1`, or `2`).
    pub quorum_checks: u8,
    /// Whether the post-loop overflow sample check triggered (`len > 0x44c` or
    /// `len >= 2^63`).
    pub post_loop_triggered: bool,
    /// Number of keys sampled by `0x3dc7f10` / `0x3dbacc0` (`min(len, 10)`
    /// when triggered, else `0`).
    pub post_loop_sampled: usize,
    /// Bytes freed via GOT `0x64df4a0` (`sdallocx(ptr, cap << 3, 0)`) after
    /// the post-loop sample collection.
    pub post_loop_freed_bytes: u64,
}

/// Evaluates the exact `#115` post-loop sample-10 trigger predicate at
/// `0x368c3d4..0x368c3ea` (Entry A) and `0x368d1ab..0x368d1c1` (Entry B):
///
/// ```text
/// test %rax, %rax
/// setns %cl
/// lea (%rax,%rax,1), %rdx
/// cmp $0x899, %rdx
/// setb %dl
/// test %dl, %cl
/// jne <skip>
/// ```
///
/// Returns `true` iff the post-loop collection runs (i.e. `map_len > 0x44c` or
/// `map_len` has its sign bit set so `2 * map_len` overflows `u64`).
#[inline]
pub const fn should_sample_post_loop(map_len: u64) -> bool {
    let non_negative = (map_len as i64) >= 0;
    let doubled_below_bound = map_len.wrapping_mul(2) < SIG_TRACKER_POST_LOOP_DOUBLE_BOUND;
    !(non_negative && doubled_below_bound)
}

/// Generic `#115` bridge raw signature tracker reconstructed from `0x368b9d0`
/// and `0x368c5b0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeSigTracker<K, V> {
    pub entries: BTreeMap<K, SigTrackerEntry<V>>,
}

impl<K, V> Default for BridgeSigTracker<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }
}

/// Entry A (`0x368b9d0`, `owner + 0x128`): epoch / validator-set finalization
/// signature tracker (`K = u64`, `V = ()`).
pub type EpochSigTracker115 = BridgeSigTracker<u64, ()>;

/// Entry B (`0x368c5b0`, `owner + 0xb8`): withdrawal finalization signature
/// tracker (`K = BridgeRequestKey`, `V = [u8; 32]`).
pub type WithdrawalSigTracker115 = BridgeSigTracker<BridgeRequestKey, SigVotedValue>;

impl<K: Ord + Clone, V: Ord + Clone> BridgeSigTracker<K, V> {
    /// Counts `voter`'s outstanding votes across all entries (`0x4352850` for
    /// Entry A, `0x4351f60` for Entry B).
    ///
    /// For each entry, counts voted values other than `entry.decided` whose
    /// `Set1` contains `voter`, accumulating with `u64::saturating_add`.
    pub fn outstanding_votes(&self, voter: &SigValidatorKey) -> u64 {
        self.entries.values().fold(0u64, |total, entry| {
            let held = entry
                .votes
                .iter()
                .filter(|(val, set)| entry.decided.as_ref() != Some(*val) && set.contains(voter))
                .count() as u64;
            total.saturating_add(held)
        })
    }

    /// Executes the shared `#115` raw signature tracker update routine for one
    /// optional voter (`0x368b9d0` / `0x368c5b0`).
    ///
    /// `post_loop_alloc_cap` specifies the `Vec` capacity returned by the
    /// post-loop collector (`0x3dc7f10` / `0x3dbacc0`) when triggered; pass
    /// `None` to use the natural sampled length `min(entries.len(), 10)`.
    pub fn update_115(
        &mut self,
        key: &K,
        value: V,
        voter: Option<SigValidatorKey>,
        authority: &impl SigTrackerAuthority,
        post_loop_alloc_cap: Option<u64>,
    ) -> SigTrackerOutcome<V> {
        let mut missing_epoch_reports = Vec::new();
        let mut outstanding_checked = None;
        let mut quorum_checks = 0u8;

        let step = self.run_voter_step(
            key,
            value,
            voter,
            authority,
            &mut missing_epoch_reports,
            &mut outstanding_checked,
            &mut quorum_checks,
        );

        let outer_len = self.entries.len() as u64;
        let post_loop_triggered = should_sample_post_loop(outer_len);
        let (post_loop_sampled, post_loop_freed_bytes) = if post_loop_triggered {
            let sampled = self
                .entries
                .keys()
                .take(SIG_TRACKER_POST_LOOP_SAMPLE_LIMIT)
                .count();
            let cap = post_loop_alloc_cap.unwrap_or(sampled as u64);
            let freed_bytes = if cap != 0 { cap.wrapping_shl(3) } else { 0 };
            (sampled, freed_bytes)
        } else {
            (0, 0)
        };

        SigTrackerOutcome {
            step,
            missing_epoch_reports,
            outstanding_checked,
            quorum_checks,
            post_loop_triggered,
            post_loop_sampled,
            post_loop_freed_bytes,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_voter_step(
        &mut self,
        key: &K,
        value: V,
        voter: Option<SigValidatorKey>,
        authority: &impl SigTrackerAuthority,
        missing_epoch_reports: &mut Vec<u16>,
        outstanding_checked: &mut Option<u64>,
        quorum_checks: &mut u8,
    ) -> SigTrackerStep<V> {
        let Some(voter) = voter else {
            return SigTrackerStep::MissingVoter;
        };

        match authority.active_member(&voter) {
            None => {
                missing_epoch_reports.push(SIG_TRACKER_MISSING_EPOCH_CODE);
                return SigTrackerStep::MissingEpoch;
            }
            Some(false) => return SigTrackerStep::NotMember,
            Some(true) => {}
        }

        let known = match self.entries.get(key) {
            Some(entry) => {
                if let Some(ref decided) = entry.decided {
                    if *decided != value {
                        return SigTrackerStep::ConflictsWithDecided;
                    }
                }
                entry.votes.contains_key(&value)
            }
            None => false,
        };

        if !known {
            let held = self.outstanding_votes(&voter);
            *outstanding_checked = Some(held);
            if held > SIG_TRACKER_OUTSTANDING_VOTE_LIMIT {
                return SigTrackerStep::OutstandingLimit(held);
            }
        }

        let entry = self.entries.entry(key.clone()).or_default();
        let set = entry.votes.entry(value.clone()).or_default();

        if entry.decided.is_some() {
            set.insert(voter);
            return SigTrackerStep::LateVote;
        }

        *quorum_checks += 1;
        let before = authority.has_quorum(set);
        set.insert(voter);
        if before {
            return SigTrackerStep::AlreadyQuorate;
        }

        *quorum_checks += 1;
        if !authority.has_quorum(set) {
            return SigTrackerStep::Pending;
        }

        entry.decided = Some(value.clone());
        SigTrackerStep::Decided {
            voters: set.clone(),
            value,
        }
    }
}

impl EpochSigTracker115 {
    /// Entry A (`0x368b9d0`) specialization for epoch finalization votes
    /// (`key: u64`, `value: ()`).
    pub fn update_epoch_115(
        &mut self,
        epoch: u64,
        voter: Option<SigValidatorKey>,
        authority: &impl SigTrackerAuthority,
        post_loop_alloc_cap: Option<u64>,
    ) -> SigTrackerOutcome<()> {
        self.update_115(&epoch, (), voter, authority, post_loop_alloc_cap)
    }
}

impl WithdrawalSigTracker115 {
    /// Entry B (`0x368c5b0`) specialization for withdrawal finalization votes
    /// (`key: &BridgeRequestKey`, `value: [u8; 32]`).
    pub fn update_withdrawal_115(
        &mut self,
        key: &BridgeRequestKey,
        value: SigVotedValue,
        voter: Option<SigValidatorKey>,
        authority: &impl SigTrackerAuthority,
        post_loop_alloc_cap: Option<u64>,
    ) -> SigTrackerOutcome<SigVotedValue> {
        self.update_115(key, value, voter, authority, post_loop_alloc_cap)
    }
}

impl SigTrackerStep<()> {
    /// 64-byte Entry A (`0x368b9d0`) output image consumed by `0x3f0e920`:
    /// qword 0 is [`SIG_TRACKER_NO_DECISION_SENTINEL`] when undecided, or the
    /// voter count (non-sentinel) on `Decided`.
    pub fn result_image_64(&self) -> [u8; SIG_TRACKER_EPOCH_RESULT_BYTES] {
        let mut image = [0u8; SIG_TRACKER_EPOCH_RESULT_BYTES];
        match self {
            Self::Decided { voters, .. } => {
                image[..8].copy_from_slice(&(voters.len() as u64).to_le_bytes());
            }
            _ => {
                image[..8].copy_from_slice(&SIG_TRACKER_NO_DECISION_SENTINEL.to_le_bytes());
            }
        }
        image
    }
}

impl SigTrackerStep<SigVotedValue> {
    /// 96-byte Entry B (`0x368c5b0`) output image consumed by `0x3f0eb10`:
    /// qword 0 is [`SIG_TRACKER_NO_DECISION_SENTINEL`] when undecided, or the
    /// voter count + 32-byte decided hash at bytes `64..96` on `Decided`.
    pub fn result_image_96(&self) -> [u8; SIG_TRACKER_WITHDRAWAL_RESULT_BYTES] {
        let mut image = [0u8; SIG_TRACKER_WITHDRAWAL_RESULT_BYTES];
        match self {
            Self::Decided { voters, value } => {
                image[..8].copy_from_slice(&(voters.len() as u64).to_le_bytes());
                image[64..].copy_from_slice(value);
            }
            _ => {
                image[..8].copy_from_slice(&SIG_TRACKER_NO_DECISION_SENTINEL.to_le_bytes());
            }
        }
        image
    }
}
