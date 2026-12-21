//! Node #115 `l1/src/abci/hash_signature_tracker.rs` full logical tracker uniting:
//! - Running unsigned max watermark (`tracker + 0x80`, `0x27605e4`, `0x5afb227`)
//! - Seal marker (`tracker + 0x90`, `0x2760627`)
//! - Saturating prune window `50_000` (`0xc350`, `0x276063a`, `0x5afb284`)
//! - Pending-map count allowance `1_000` (`0x3e8`, `0x5afa04e`)
//! - Pre-insertion admission (`node115-digest-vote-admission`)
//! - Two-gate support transition (`node115-digest-support-gate`)
//! - Extraction, registry remap, drain (`node115-digest-reference-handoff`)
//! - Quorum sink JSON serialization (`node115-quorum-line`)

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use node115_abci_checkpoint_replay_fixture::{
    ACTION_TAG_ABCI_DIGEST_VOTE, ExternalDigestVote, SupportContext, VOTE_HEIGHT_EXCLUSIVE_LIMIT,
};
use node115_digest_reference_handoff::{
    Digest, MemberId, ReferenceRow, Registry, TrackerProjection,
};
use node115_digest_support_gate::supports;
use node115_digest_vote_admission::{
    Admission, Snapshot as AdmissionSnapshot, Voter, admission_for,
};
use node115_quorum_line::quorum_log_line;

/// Saturating prune window observed at `0x276063a` and `0x5afb284` (`0xc350`).
pub const PRUNE_WINDOW_HEIGHTS: u64 = 50_000;

/// Pending-map count allowance for the native secondary timer budget.
pub const PENDING_CUTOFF_WINDOW: u64 = 1_000;

/// Secondary elapsed-time threshold at `0x515233b` (60 seconds).
const PENDING_TIMER_SECONDARY_NANOS: u64 = 60_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimedDrainError {
    InvalidDelay,
    MissingTimestamp { height: u64 },
}

/// Exact `qrs` (`tracker + 0x48`) element stride observed at `0x27600f0` (`0x68` = 104 bytes).
pub const QRS_ENTRY_SIZE_BYTES: usize = 0x68;

/// Exact 6-field serialization wire order proven in `0x275ef30..0x275f127` (`.rodata 0x5f6b28`).
pub const HASH_SIGNATURE_TRACKER_WIRE_FIELDS: [&str; 6] =
    ["tracker", "qrs", "highest_quorum_height", "htm", "adu", "h"];

mod quorum_tag;
mod record_vote;
pub use quorum_tag::QuorumTag;
pub use record_vote::{
    LOCATION_LINE_PRUNE_BELOW, LOCATION_LINE_SCHEDULE_INSERT, REPORT_CODE_TWIN_A,
    REPORT_CODE_TWIN_B, REPORT_LINE_PRIOR_LOOKUP, REPORT_LINE_REPLACED_MISMATCH,
    TRACKER_RECORD_ERR_UNAUTHORIZED_TAG, TRACKER_RECORD_OK_TAG, TrackerRecordTwin,
    TrackerRecordVoteError, TrackerRecordVoteHooks, TrackerRecordVoteOutcome, TrackerVoteCallEvent,
    TrackerVoteMessage, TrackerVoteRecord, TrackerVoteReport,
};

/// Binary-proven 2-variant `QuorumStatus` wire encoding (`0x28a05e0..0x28a0856`, `.rodata 0x5ff063`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuorumStatus {
    /// Unit variant `"N"` (`0x5ff063`).
    NoQuorum,
    /// Payload variant `"Q"` (`0x5ff065`).
    Quorum(Digest),
}

impl QuorumStatus {
    pub const fn wire_tag(self) -> &'static str {
        match self {
            Self::NoQuorum => "N",
            Self::Quorum(_) => "Q",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordVoteResult {
    pub accepted_height_bound: bool,
    pub admissions: Vec<Admission>,
    pub selected_transition: bool,
    pub prune_cutoff: Option<u64>,
    pub sealed_now: bool,
}

/// Convert an `f64` delay in seconds (`[tracker + 0x88]`, `0x515218d..0x51521da`)
/// into nanoseconds rounded to nearest, ties to even, then saturated to `i64::MAX`.
pub fn delay_secs_to_nanos(delay_secs: f64) -> Option<u64> {
    if !delay_secs.is_finite() || delay_secs < 0.0 {
        return None;
    }
    let cap = i64::MAX as u128;
    let nanos = Duration::try_from_secs_f64(delay_secs)
        .map(|duration| duration.as_nanos())
        .unwrap_or(cap);
    Some(nanos.min(cap) as u64)
}

/// Timer eligibility predicate observed at `0x515218d..0x51522cd`:
/// eligible iff `current_nanos >= inserted_nanos + delay_nanos`.
pub fn timer_is_mature(inserted_nanos: u64, delay_secs: f64, current_nanos: u64) -> bool {
    let Some(delay_nanos) = delay_secs_to_nanos(delay_secs) else {
        return false;
    };
    timer_has_elapsed(inserted_nanos, delay_nanos, current_nanos)
}

fn timer_has_elapsed(inserted_nanos: u64, delay_nanos: u64, current_nanos: u64) -> bool {
    current_nanos >= inserted_nanos.saturating_add(delay_nanos)
}

/// Invalid input to the #115 compact checkpoint timer projection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompactTimerFixtureError {
    WrongSize { actual: usize },
    HeightMismatch { expected: u64, actual: u64 },
    InvalidDelay { bits: u64 },
}

/// The validated timer delay from a caller-pinned compact checkpoint fixture.
///
/// This read-only projection accepts the #115 compact state layout at restored height
/// H. Entry and comparison timestamps remain caller-supplied linear nanoseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RestoredTimerDelay {
    nanos: u64,
}

impl RestoredTimerDelay {
    pub fn from_compact_checkpoint(
        image: &[u8],
        expected_height: u64,
    ) -> Result<Self, CompactTimerFixtureError> {
        const IMAGE_SIZE: usize = 0x42c8;
        const HEIGHT_OFFSET: usize = 0x28;
        const DELAY_OFFSET: usize = 0x3ed8;

        let image: &[u8; IMAGE_SIZE] =
            image
                .try_into()
                .map_err(|_| CompactTimerFixtureError::WrongSize {
                    actual: image.len(),
                })?;
        let actual = u64::from_le_bytes(image[HEIGHT_OFFSET..][..8].try_into().unwrap());
        if actual != expected_height {
            return Err(CompactTimerFixtureError::HeightMismatch {
                expected: expected_height,
                actual,
            });
        }
        let bits = u64::from_le_bytes(image[DELAY_OFFSET..][..8].try_into().unwrap());
        delay_secs_to_nanos(f64::from_bits(bits))
            .map(|nanos| Self { nanos })
            .ok_or(CompactTimerFixtureError::InvalidDelay { bits })
    }

    pub const fn nanos(self) -> u64 {
        self.nanos
    }

    pub fn is_mature(self, inserted_nanos: u64, current_nanos: u64) -> bool {
        timer_has_elapsed(inserted_nanos, self.nanos, current_nanos)
    }
}

/// Complete offline logical model of `HashSignatureTracker` (`S + 0x3e50`).
#[derive(Clone, Debug, Default)]
pub struct HashSignatureTracker {
    pub snapshot: AdmissionSnapshot,
    pub handoff: TrackerProjection,
    /// `tracker + 0x60`: heights scheduled for timer-gated drain.
    pub pending_heights: BTreeSet<u64>,
    /// `tracker + 0x80`: unsigned running maximum height observed across transitions.
    pub max_watermark: u64,
    /// `tracker + 0x90`: seal marker set when a transitioning height equals `seal_target`.
    pub seal_marker: bool,
    /// `tracker + 0x91..+0xb2`: optional pre-seal boundary digest (`0 = None`, `1 = Some([u8; 32])`).
    ///
    /// Written before `recover`/`check` in `0x27606d0`/`0x2760bc0` when unsealed,
    /// `height == boundary_height`, and the privileged predicate holds; cleared to `None`
    /// atomically alongside `seal_marker = true` (`mov WORD PTR [r14+0x90], 0x1`) in
    /// `0x27605d0`/`0x27604d0`.
    pub boundary_digest: Option<Digest>,
    /// `tracker + 0x38`: count-gate fraction, written by the threshold setters
    /// `0x54cf1b0` / `0x54cf3c0` (selectors 2 and 3) and read by the recheck producers.
    pub count_fraction: f64,
    /// `tracker + 0x40`: second f64 the same setters write; the recheck does not read it.
    pub second_fraction: f64,
}

/// Clamp applied by the #115 callers `0x538cd30` / `0x5397b50` (`0x538d337..0x538d39d`,
/// `0x5398157..0x53981bd`) before they call the threshold setter. A non-finite count fraction
/// becomes 1.0; a finite one is `minsd(0.7, maxsd(0.0, x))`, so -0.0 stays -0.0. A non-finite
/// second value becomes 1.0. Executed in RE-009-i3923-hash-signature-threshold-dispatch-115.
pub fn clamp_quorum_fractions(count_fraction: f64, second: f64) -> (f64, f64) {
    let fraction = if count_fraction.is_finite() {
        // maxsd keeps its first operand only when it is strictly greater, minsd only when less.
        let floored = if 0.0 > count_fraction {
            0.0
        } else {
            count_fraction
        };
        if 0.7 < floored { 0.7 } else { floored }
    } else {
        1.0
    };
    (fraction, if second.is_finite() { second } else { 1.0 })
}

impl HashSignatureTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an admitted external `0xdd` vote, update watermark/seal/pruning on a
    /// false->true selection transition, and mirror state into `TrackerProjection`.
    pub fn record_vote(
        &mut self,
        vote: &ExternalDigestVote,
        support: &SupportContext,
        seal_target: Option<u64>,
    ) -> Option<RecordVoteResult> {
        if vote.action_tag != ACTION_TAG_ABCI_DIGEST_VOTE {
            return None;
        }
        if vote.height >= VOTE_HEIGHT_EXCLUSIVE_LIMIT {
            return Some(RecordVoteResult {
                accepted_height_bound: false,
                admissions: Vec::new(),
                selected_transition: false,
                prune_cutoff: None,
                sealed_now: false,
            });
        }

        let mut admissions = Vec::new();
        let mut transitioned = false;
        let ordered_keys: [Option<(Voter, bool)>; 2] = [
            vote.voter_32.map(|(k, e)| (Voter::Key32(k), e)),
            vote.voter_20.map(|(k, e)| (Voter::Key20(k), e)),
        ];

        for (voter, eligible) in ordered_keys.into_iter().flatten() {
            let decision = admission_for(&self.snapshot, vote.height, vote.digest, voter, eligible);
            admissions.push(decision);
            if !matches!(
                decision,
                Admission::ExistingCandidate | Admission::AdmitNew { .. }
            ) {
                continue;
            }
            let entry = self.snapshot.entry(vote.height).or_default();
            let cand = entry.candidates.entry(vote.digest).or_default();
            let before = if entry.selected.is_some() {
                true
            } else {
                supports(
                    &support.weights_32,
                    &cand.keys32,
                    support.fraction_20,
                    &support.eligible_20,
                    support.stored_total_20,
                    &cand.keys20,
                )
            };
            match voter {
                Voter::Key32(k) => {
                    cand.keys32.insert(k);
                }
                Voter::Key20(k) => {
                    cand.keys20.insert(k);
                }
            }
            if !before {
                let after = supports(
                    &support.weights_32,
                    &cand.keys32,
                    support.fraction_20,
                    &support.eligible_20,
                    support.stored_total_20,
                    &cand.keys20,
                );
                if after {
                    entry.selected = Some(vote.digest);
                    transitioned = true;
                }
            }
            let handoff_entry = self.handoff.heights.entry(vote.height).or_default();
            handoff_entry.selected = entry.selected;
            let ids: BTreeSet<MemberId> = cand.keys32.clone();
            handoff_entry.candidates.insert(vote.digest, ids);
        }

        let prune_cutoff = transitioned.then(|| self.schedule_selection(vote.height, seal_target));

        Some(RecordVoteResult {
            accepted_height_bound: true,
            admissions,
            selected_transition: transitioned,
            prune_cutoff,
            sealed_now: transitioned && seal_target == Some(vote.height),
        })
    }

    // Both the immediate vote and the validator recheck use the transitioning
    // height for the seal and cutoff, even when the running maximum is higher.
    fn schedule_selection(&mut self, height: u64, seal_target: Option<u64>) -> u64 {
        self.max_watermark = self.max_watermark.max(height);
        self.pending_heights.insert(height);
        if seal_target == Some(height) {
            self.seal_marker = true;
            self.boundary_digest = None;
        }
        let cutoff = height.saturating_sub(PRUNE_WINDOW_HEIGHTS);
        self.prune_below(cutoff);
        cutoff
    }

    /// Re-evaluate pending unselected candidates after a staking/validator update
    /// (`0x54cae80 -> 0x5afa3b0 -> 0x5373e40`). Returns heights that newly transitioned.
    pub fn recheck_candidates(&mut self, support: &SupportContext) -> Vec<u64> {
        self.recheck_candidates_with_seal_target(support, None)
    }

    /// The selected recheck at 0x5afa4d0 compares each promoted height
    /// against the saved target and sets the marker before pruning.
    pub fn recheck_candidates_with_seal_target(
        &mut self,
        support: &SupportContext,
        seal_target: Option<u64>,
    ) -> Vec<u64> {
        let mut newly_selected = Vec::new();
        for (&height, entry) in &mut self.snapshot {
            if entry.selected.is_some() {
                continue;
            }
            let winner = entry
                .candidates
                .iter()
                .find(|(_, cand)| {
                    supports(
                        &support.weights_32,
                        &cand.keys32,
                        support.fraction_20,
                        &support.eligible_20,
                        support.stored_total_20,
                        &cand.keys20,
                    )
                })
                .map(|(&digest, _)| digest);
            if let Some(digest) = winner {
                entry.selected = Some(digest);
                self.handoff.heights.entry(height).or_default().selected = Some(digest);
                newly_selected.push(height);
            }
        }
        for &h in &newly_selected {
            self.schedule_selection(h, seal_target);
        }
        newly_selected
    }

    /// Threshold setter, selectors 2 and 3 (`0x54cf1b0` -> `0x54cae80`, `0x54cf3c0` -> `0x54ca6b0`):
    /// store the pair at `tracker + 0x38` / `+0x40` bit for bit, then run the recheck
    /// (`0x5afa5d0` for selector 2, `0x5afa3b0` for selector 3) with the stored count fraction
    /// in place of `support.fraction_20`. No clamp happens here; callers clamp first.
    pub fn set_fractions_and_recheck(
        &mut self,
        count_fraction: f64,
        second: f64,
        support: &SupportContext,
        seal_target: Option<u64>,
    ) -> Vec<u64> {
        self.count_fraction = count_fraction;
        self.second_fraction = second;
        let support = SupportContext {
            fraction_20: self.count_fraction,
            ..support.clone()
        };
        self.recheck_candidates_with_seal_target(&support, seal_target)
    }

    /// Prune tracker height entries strictly below `cutoff`.
    ///
    /// Only the `+0x18` height map is pruned. The four #115 prune bodies
    /// (`0x5376540`/`0x5376f80`/`0x28ac490`/`0x28aced0`) write only
    /// `tracker + 0x18..+0x38`, and executing the recheck bodies `0x5afa3b0`/`0x5afa5d0`
    /// keeps every `+0x60` schedule row below the cutoff
    /// (RE-009-i3923-hash-signature-prune-115, RE-009-i3923-hash-signature-recheck-115).
    /// Scheduled heights leave only through the timer drain.
    pub fn prune_below(&mut self, cutoff: u64) {
        self.snapshot.retain(|&h, _| h >= cutoff);
        self.handoff.heights.retain(|&h, _| h >= cutoff);
    }

    /// Drain timer-eligible heights (`0x5afa030`), returning both the drained rows
    /// and their serialized `abci_digest_quorum` JSON sink lines (`node115-quorum-line`).
    pub fn drain_eligible(
        &mut self,
        timer_eligible_heights: &[u64],
        registry: &Registry,
        registry_context: u64,
    ) -> (Vec<ReferenceRow>, Vec<String>) {
        for &h in timer_eligible_heights {
            if self.pending_heights.remove(&h) {
                self.handoff.extract_selected(h, registry, registry_context);
            }
        }
        let rows = self.handoff.drain_ready();
        let quorum_lines = rows.iter().map(quorum_log_line).collect();
        (rows, quorum_lines)
    }

    /// Apply the ordinary pending-timer drain to offline, normalized timestamps.
    /// Primary maturity delivers through the existing drain. Secondary expiry drops
    /// pending entries without producing a digest, capped by the initial map length.
    pub fn drain_timed(
        &mut self,
        inserted_at_nanos: &BTreeMap<u64, u64>,
        delay_secs: f64,
        current_nanos: u64,
        registry: &Registry,
        registry_context: u64,
    ) -> Result<(Vec<ReferenceRow>, Vec<String>), TimedDrainError> {
        let delay = delay_secs_to_nanos(delay_secs).ok_or(TimedDrainError::InvalidDelay)?;
        let mut secondary_budget = self
            .pending_heights
            .len()
            .saturating_sub(PENDING_CUTOFF_WINDOW as usize);
        let mut eligible = Vec::new();
        let mut expired = Vec::new();
        for &height in &self.pending_heights {
            let inserted = inserted_at_nanos
                .get(&height)
                .copied()
                .ok_or(TimedDrainError::MissingTimestamp { height })?;
            let Some(elapsed) = current_nanos.checked_sub(inserted) else {
                continue;
            };
            if elapsed >= delay {
                eligible.push(height);
            } else if elapsed >= PENDING_TIMER_SECONDARY_NANOS && secondary_budget != 0 {
                expired.push(height);
                secondary_budget -= 1;
            }
        }
        for height in expired {
            self.pending_heights.remove(&height);
        }
        Ok(self.drain_eligible(&eligible, registry, registry_context))
    }

    pub fn selected_digest(&self, height: u64) -> Option<Digest> {
        self.snapshot.get(&height)?.selected
    }

    pub fn quorum_status(&self, height: u64) -> QuorumStatus {
        match self.selected_digest(height) {
            Some(digest) => QuorumStatus::Quorum(digest),
            None => QuorumStatus::NoQuorum,
        }
    }

    /// Synthetic height-window filter retained for callers supplying their own pruning policy.
    /// The native secondary timer branch instead uses a count-based budget.
    pub fn prune_pending_window(&mut self, current_height: u64) -> u64 {
        let cutoff = current_height.saturating_sub(PENDING_CUTOFF_WINDOW);
        self.pending_heights.retain(|&h| h >= cutoff);
        cutoff
    }

    pub fn retained_heights(&self) -> BTreeMap<u64, Option<Digest>> {
        self.snapshot
            .iter()
            .map(|(&h, e)| (h, e.selected))
            .collect()
    }
}
