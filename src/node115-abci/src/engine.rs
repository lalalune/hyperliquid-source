//! Node #115 `l1/src/abci/engine.rs` block-execution, root-cadence, quorum-sink,
//! and EVM checkpoint maintenance engine.
//!
//! Binary anchors (`RE-009-node115-abci-crate-map`, `RE-009-node115-expected-root-provenance`):
//! - `0x5a04e40..0x5a065f8` (`engine.rs:168..175, 262, 431`): single-owner apply_block
//! - `0x5a07ec0..0x5a0871c` (`engine.rs:316:46`): end_root_selector (`% 10_000 == 0` / hardfork / `% cadence`)
//! - `0x4d98c40..0x4d98f80` (`engine.rs:332, 339`): `tar_evm_checkpoints` vs `prune_lowest_evm_checkpoints(100)`
//! - `0x38c40f0..0x38c51ee` (`engine.rs:514`): daily EVM checkpoint tar (`TAR_COMPLETE`, `tar -C <dir> -cf <out> <name>`)

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use node115_abci_checkpoint_replay_fixture::{
    BlockAdmissionError, DEFAULT_ROOT_CADENCE_MODULUS, ExternalDigestVote, RootProvenance,
    RootSelectorCell, SelectorTrace, SupportContext, select_root_impl, validate_digest_votes,
    validate_unfrozen,
};
pub use node115_chain_name_codec::ChainName;
use node115_digest_reference_handoff::{Digest, Registry, ReplayHandoff, replay_handoff};
use node115_raw_history_retention::{prune_through, publish_into};

use crate::abci_hash::{
    AbciHashRecord, EncodeError, ReductionNode, ReductionRow, compute_linked_l1_digest,
    compute_reduction_node_root, compute_reduction_tree_root,
};
use crate::hash_signature_tracker::{HashSignatureTracker, RecordVoteResult};
use crate::state::{AbciState, ApplyBlockPreconditionError, ClockWords};

/// Exact retention count passed to `prune_lowest_evm_checkpoints` at `0x4d98d51` (`mov esi, 0x64`).
pub const PRUNE_KEEP_EVM_CHECKPOINTS: usize = 100;

mod archive_marker;
pub use archive_marker::{TAR_COMPLETE_MARKER, mark_daily_evm_checkpoints};
mod daily_archive;
pub use daily_archive::{DailyArchiveIo, DailyArchiveWarning, archive_daily_evm_checkpoints};

/// Per-checkpoint deletion sentinel checked by `0x3d5dca0` (`0x3d5dd85`, rodata `0x44c7fc`).
pub const MARKED_FOR_DELETION_MARKER: &str = "MARKED_FOR_DELETION";

/// Daily EVM checkpoint archive subdirectory observed at `0x38c4478` (rodata `0x438f1d`).
pub const DAILY_EVM_CHECKPOINTS_SUBDIR: &str = "data/daily_evm_checkpoints";

/// Block input for `AbciEngine::apply_block`.
#[derive(Clone, Debug)]
pub struct EngineBlock {
    pub prev_round: u64,
    pub new_round: u64,
    pub expected_loader_seq: u64,
    pub expected_copied_round: u64,
    pub external_votes: Vec<ExternalDigestVote>,
    pub timer_eligible_heights: Vec<u64>,
    pub synthetic_local_root: Option<Digest>,
}

/// Fields consumed from the nested block by compact apply at 0x5a04e71.
/// This is an in-memory projection, not a wire decoder.
#[derive(Clone, Debug)]
pub struct CompactReplayBlock {
    block: EngineBlock,
    header_actions: u64,
    incoming_clock: ClockWords,
}

impl CompactReplayBlock {
    /// Supply the pointee at outer +0x18, never a native pointer. Ignore the
    /// vector allocation words and any bytes after the clock. Vote routing
    /// and timer eligibility are separate inputs to the replay fixture.
    pub fn from_nested_prefix(
        bytes: &[u8],
        external_votes: Vec<ExternalDigestVote>,
        timer_eligible_heights: Vec<u64>,
    ) -> Option<Self> {
        let prefix = bytes.first_chunk::<0x44>()?;
        let word = |offset: usize| u64::from_le_bytes(prefix[offset..][..8].try_into().unwrap());
        let dword = |offset: usize| u32::from_le_bytes(prefix[offset..][..4].try_into().unwrap());
        Some(Self {
            block: EngineBlock {
                prev_round: word(0x20),
                new_round: word(0x18),
                expected_loader_seq: word(0x28),
                expected_copied_round: word(0x30),
                external_votes,
                timer_eligible_heights,
                synthetic_local_root: None,
            },
            header_actions: word(0x10),
            incoming_clock: ClockWords {
                date_word: dword(0x38),
                seconds: dword(0x3c),
                nanos: dword(0x40),
            },
        })
    }

    /// Bind prepared rows without replacing the independent header count.
    /// The restored image takes precedence over the synthetic chain fallback.
    pub fn input<'a, T>(&'a self, rows: &'a [T], chain: ChainName) -> CheckpointBlockInput<'a, T> {
        CheckpointBlockInput {
            block: &self.block,
            rows,
            header_actions: self.header_actions,
            chain,
            incoming_clock: Some(self.incoming_clock),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EngineBlockReport {
    pub height: u64,
    pub round: u64,
    pub vote_results: Vec<RecordVoteResult>,
    pub quorum_sink_lines: Vec<String>,
    pub handoff: ReplayHandoff,
    pub local_root: Option<(RootProvenance, SelectorTrace)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoredRootReport {
    pub height: u64,
    pub digest: Digest,
    pub selector: SelectorTrace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoredRootError {
    ReplayAlreadyStarted,
    Encode(EncodeError),
}

impl RestoredRootReport {
    fn into_successor(self) -> (RootProvenance, SelectorTrace) {
        (
            RootProvenance::LocalPostComparison {
                height: self.height,
                selector_byte: self.selector.selector_byte,
                digest: self.digest,
            },
            self.selector,
        )
    }
}

/// The freeze token wins when a scheduled freeze coincides with the fixed interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointKind {
    Periodic,
    Freeze,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootPlan {
    Skip,
    RawOnly,
    Checkpoint(CheckpointKind),
}

impl RootPlan {
    /// Shared selector for the logical engine and both native history layouts.
    pub(crate) fn select(
        height: u64,
        freeze_height: Option<u64>,
        replay: bool,
        cadence: u64,
    ) -> Result<Self, RootPlanError> {
        let fixed = height.is_multiple_of(DEFAULT_ROOT_CADENCE_MODULUS);
        if let Some(freeze) = freeze_height
            && freeze < height
            && (!fixed || !replay)
        {
            return Err(RootPlanError::PastFreeze { height, freeze });
        }
        if replay {
            return Ok(RootPlan::Skip);
        }
        if freeze_height == Some(height) {
            return Ok(RootPlan::Checkpoint(CheckpointKind::Freeze));
        }
        if fixed {
            return Ok(RootPlan::Checkpoint(CheckpointKind::Periodic));
        }
        match height.checked_rem(cadence) {
            Some(0) => Ok(RootPlan::RawOnly),
            Some(_) => Ok(RootPlan::Skip),
            None => Err(RootPlanError::ZeroInterval),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootPlanError {
    PastFreeze { height: u64, freeze: u64 },
    ZeroInterval,
}

/// Logical fields of the selector's 128-byte result. The storage helper's
/// native descriptor and its lifetime are outside this projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkedCheckpoint {
    pub kind: CheckpointKind,
    pub serialized_state: Vec<u8>,
    pub height: u64,
    pub linked_digest: Digest,
    pub raw_digest: Digest,
}

mod checkpoint_queue;
pub use checkpoint_queue::CheckpointQueueWords;

/// Outcome of the compact post-block gate at 0x5a6db30. Queue contains
/// the 40-byte record. The checkpoint itself is retained on this path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointHandoff {
    Discard,
    Retain,
    Queue([u8; 40]),
    CounterOverflow,
}

impl LinkedCheckpoint {
    /// Project a completed selector result at a stable height. This does
    /// not perform the native queue's compare-exchange or notification.
    pub fn handoff(&self, task_flag: u8, queue_guard: u64) -> CheckpointHandoff {
        let outcome = self.prepare_handoff(task_flag);
        if matches!(outcome, CheckpointHandoff::Queue(_)) {
            if queue_guard & 1 != 0 {
                return CheckpointHandoff::Retain;
            }
            if queue_guard == u64::MAX - 1 {
                return CheckpointHandoff::CounterOverflow;
            }
        }
        outcome
    }

    fn prepare_handoff(&self, task_flag: u8) -> CheckpointHandoff {
        if !self.height.is_multiple_of(DEFAULT_ROOT_CADENCE_MODULUS) {
            return CheckpointHandoff::Discard;
        }
        if task_flag == 1 || self.kind == CheckpointKind::Freeze {
            return CheckpointHandoff::Retain;
        }
        let mut record = [0; 40];
        record[..8].copy_from_slice(&self.height.to_le_bytes());
        record[8..].copy_from_slice(&self.linked_digest);
        CheckpointHandoff::Queue(record)
    }
}

#[derive(Debug)]
pub enum CheckpointExecutionError {
    ReplayAlreadyStarted,
    Pipeline(ApplyBlockPipelineError),
    Plan(RootPlanError),
    Encode(EncodeError),
    /// The raw sink precedes checkpoint serialization. Preserve its output
    /// for callers even when the serializer fails.
    Serialize {
        source: std::io::Error,
        raw_hash_line: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RootPublication {
    pub raw: RestoredRootReport,
    pub raw_hash_line: String,
    pub checkpoint: Option<LinkedCheckpoint>,
}

#[derive(Clone, Debug)]
pub struct CheckpointBlockInput<'a, T> {
    pub block: &'a EngineBlock,
    pub rows: &'a [T],
    pub header_actions: u64,
    /// Fallback for synthetic states without a compact image.
    pub chain: ChainName,
    /// None leaves the clock pair unchanged for fixtures without clock inputs.
    pub incoming_clock: Option<ClockWords>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointBlockReport {
    /// Canonical option tags at 0x5a05fce..0x5a06001. No result is
    /// constructed on the mismatch diagnostic path.
    pub freeze_changed: Option<bool>,
    pub pipeline: ApplyBlockPipelineReport,
    pub raw_hash_line: Option<String>,
    pub checkpoint: Option<LinkedCheckpoint>,
    pub pruned_linked_entries: usize,
}

/// Exempt `STATIC_CONFIG.aws_name` bitmask at `0x1563fe7` (`bt 0x2000800a1, rax` for `rax <= 0x21`):
/// skips yesterday's `periodic_abci_states` cleanup for AWS name tags `{0, 5, 7, 19, 33}`.
pub const PERIODIC_ABCI_CLEANUP_EXEMPT_AWS_MASK: u64 = 0x0000_0002_0008_00a1;

/// Error returned by `#115` `0x1567ad0` (`calendar_hour`, GOT `0x64e0f58`) when `seconds_of_day`
/// overflows `u8` hours (`>= 0xe1000` / `921_600`) or exceeds hour 24 (`>= 0x15f90` / `90_000`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CalendarHourError {
    /// `seconds_of_day >= 921_600` (`0xe1000` -> `0x1567b01` `TryFromIntError` unwrap).
    U8Overflow { seconds_of_day: u32 },
    /// `90_000 <= seconds_of_day < 921_600` (`0x15f90` -> `0x1567b26` `"hour out of range: {hour}"`).
    OutOfRange { hour: u8 },
}

/// Exact `#115` `0x1567ad0` (`base/src/time.rs:57`) UTC hour extraction from `seconds_of_day`.
/// Accepts leap-second hours `0..=24` (`seconds_of_day < 90_000`).
pub const fn calendar_hour_115(seconds_of_day: u32) -> Result<u8, CalendarHourError> {
    if seconds_of_day >= 0x000e_1000 {
        return Err(CalendarHourError::U8Overflow { seconds_of_day });
    }
    let hour = (seconds_of_day / 3600) as u8;
    if seconds_of_day >= 0x0001_5f90 {
        return Err(CalendarHourError::OutOfRange { hour });
    }
    Ok(hour)
}

/// Outcome of the post-checkpoint daily `periodic_abci_states` cleanup gate
/// (`0x5a080be..0x5a081e0` -> `0x1563fc0`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeriodicCleanupDecision {
    /// `calendar_hour(now) < 2` (`0x5a080d0`: `cmp al, 2; jb 0x5a081e0`); `0x1563fc0` is bypassed.
    SkippedBeforeHourTwo { hour: u8 },
    /// Reached `0x1563fc0`, skipped because `chain_tag != 2` (`ChainName::Testnet`) or
    /// `aws_name` is in [`PERIODIC_ABCI_CLEANUP_EXEMPT_AWS_MASK`] (`{0, 5, 7, 19, 33}`).
    SkippedByGate,
    /// Reached `0x1563fc0` with `chain_tag == 2` and non-exempt `aws_name`; probes `is_dir`
    /// and invokes `remove_dir` on yesterday's `periodic_abci_states` directory.
    EligibleForRemoval,
}

/// Evaluate `#115` `0x5a080be..0x5a081e0` + `0x1563fc0` on a checkpoint path.
pub const fn evaluate_periodic_abci_cleanup(
    now: ClockWords,
    chain_tag: u8,
    aws_name: u8,
) -> Result<PeriodicCleanupDecision, CalendarHourError> {
    let hour = match calendar_hour_115(now.seconds) {
        Ok(h) => h,
        Err(err) => return Err(err),
    };
    Ok(periodic_cleanup_for_hour(hour, chain_tag, aws_name))
}

const fn periodic_cleanup_for_hour(
    hour: u8,
    chain_tag: u8,
    aws_name: u8,
) -> PeriodicCleanupDecision {
    if hour < 2 {
        return PeriodicCleanupDecision::SkippedBeforeHourTwo { hour };
    }
    if chain_tag != ChainName::Testnet.tag() {
        return PeriodicCleanupDecision::SkippedByGate;
    }
    if aws_name <= 0x21 && ((PERIODIC_ABCI_CLEANUP_EXEMPT_AWS_MASK >> aws_name) & 1) != 0 {
        return PeriodicCleanupDecision::SkippedByGate;
    }
    PeriodicCleanupDecision::EligibleForRemoval
}

/// Exact 64-byte `visor_abci_state` snapshot packed by `0x5a07ec0` (`0x5a081e0..0x5a08250`)
/// and `0x5a08720` (`0x5a08a40..0x5a08ab0`) before calling `0x5942b40`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VisorAbciStateSnapshot {
    pub scheduled_freeze_height: Option<u64>,
    pub hardfork_version: u64,
    pub initial_height: u64,
    pub height: u64,
    pub consensus_time: ClockWords,
    pub wall_clock_time: ClockWords,
}

/// Fixed-clock inputs for [`AbciEngine::select_end_of_block_root`].
/// Use [`AbciEngine::select_end_of_block_root_with_clock`] when time can advance during a block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndOfBlockSelectorEnv {
    pub now: ClockWords,
    pub chain_tag: u8,
    pub aws_name: u8,
}

/// Error returned by [`AbciEngine::select_end_of_block_root`] matching `#115` `0x5a07ec0` panics/traps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndOfBlockSelectorError {
    Plan(RootPlanError),
    CalendarHour(CalendarHourError),
}

/// Complete observable outcome of `#115` `0x5a07ec0` / `0x5a08720`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndOfBlockSelectorReport {
    pub plan: RootPlan,
    pub raw_digest: Option<Digest>,
    pub checkpoint: Option<LinkedCheckpoint>,
    pub periodic_cleanup: Option<PeriodicCleanupDecision>,
    pub visor_snapshot: Option<VisorAbciStateSnapshot>,
    /// `Some(daily_tar)` iff `0x5a08351..0x5a084f1` triggers EVM checkpoint maintenance (`0x4d98c40`).
    pub evm_maintenance_daily_tar: Option<bool>,
}

/// Output of [`AbciEngine::select_end_of_block_root_with_clock`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimedEndOfBlockSelection {
    pub report: EndOfBlockSelectorReport,
    /// Input to the cleanup directory's local-date conversion at `0x5a08148`.
    /// Sampled after the hour check, even if the chain or AWS gate then skips removal.
    pub cleanup_path_time: Option<ClockWords>,
}

/// Cohesive offline ABCI engine uniting `AbciState`, `HashSignatureTracker` (`S + 0x3e50`),
/// quorum JSON sink (`ctx + 0x280`), local raw-root history (`ctx + 0x400`), and root selector cell (`0x6500098`).
#[derive(Clone, Debug)]
pub struct AbciEngine {
    pub state: AbciState,
    pub tracker: HashSignatureTracker,
    pub local_raw_history: BTreeMap<u64, Digest>,
    /// Linked L1 digests (+0x3e0) never supply the ABCI comparison at +0x400.
    pub linked_history: BTreeMap<u64, Digest>,
    pub raw_quorum_height: Option<u64>,
    pub linked_quorum_height: Option<u64>,
    pub quorum_sink_log: Vec<String>,
    pub selector_cell: RootSelectorCell,
    pub seal_target: Option<u64>,
    root_context_mode: u32,
    /// Stable single-owner projection of the mode-2 counter at ctx+0x458 -> +0x10.
    pub shared_height: u64,
    /// Kept wall-clock timestamp at `ctx + 0x460..0x46c` for the 3-hour EVM maintenance gate (`0x5a0838e`).
    pub last_evm_maintenance_time: ClockWords,
    /// Daily EVM tar flag at `ctx + 0x46d` forwarded to `dispatch_evm_maintenance` (`0x5a0836d`).
    pub daily_evm_tar: bool,
}

impl AbciEngine {
    pub fn new(state: AbciState) -> Self {
        Self {
            shared_height: state.height(),
            state,
            tracker: HashSignatureTracker::new(),
            local_raw_history: BTreeMap::new(),
            linked_history: BTreeMap::new(),
            raw_quorum_height: None,
            linked_quorum_height: None,
            quorum_sink_log: Vec::new(),
            selector_cell: RootSelectorCell::default(),
            seal_target: None,
            root_context_mode: 0,
            last_evm_maintenance_time: ClockWords {
                date_word: 0,
                seconds: 0,
                nanos: 0,
            },
            daily_evm_tar: false,
        }
    }

    /// Use the supplied offline context mode for the #115 post-comparison root gate.
    pub fn with_root_context_mode(mut self, context_mode: u32) -> Self {
        self.root_context_mode = context_mode;
        self
    }

    /// Configure the kept EVM maintenance clock (`ctx + 0x460`) and daily tar flag (`ctx + 0x46d`).
    pub fn with_evm_maintenance_state(mut self, last_time: ClockWords, daily_tar: bool) -> Self {
        self.last_evm_maintenance_time = last_time;
        self.daily_evm_tar = daily_tar;
        self
    }

    /// Evaluate `#115` `0x5a07f2e` + `0x5a08351..0x5a084f1`:
    /// - Mode 2 exits early before reading the clock or updating `last_evm_maintenance_time`.
    /// - Different `date_word` triggers immediately without calling `calendar_hour_115`.
    /// - Equal `date_word` checks `calendar_hour_115(now) / 3 != calendar_hour_115(last) / 3`.
    /// - Updates `last_evm_maintenance_time = now` iff maintenance triggers.
    pub fn check_evm_maintenance_due(
        &mut self,
        now: ClockWords,
    ) -> Result<Option<bool>, CalendarHourError> {
        if self.root_context_mode == 2 {
            return Ok(None);
        }
        if now.date_word != self.last_evm_maintenance_time.date_word {
            self.last_evm_maintenance_time = now;
            return Ok(Some(self.daily_evm_tar));
        }
        let now_hour = calendar_hour_115(now.seconds)?;
        let last_hour = calendar_hour_115(self.last_evm_maintenance_time.seconds)?;
        if now_hour / 3 != last_hour / 3 {
            self.last_evm_maintenance_time = now;
            Ok(Some(self.daily_evm_tar))
        } else {
            Ok(None)
        }
    }

    /// Project the exact 64-byte `visor_abci_state` snapshot built at `0x5a081e0..0x5a08250`.
    pub fn visor_abci_state_snapshot(&self, wall_clock_time: ClockWords) -> VisorAbciStateSnapshot {
        let consensus_time = self.state.clocks.map_or(
            ClockWords {
                date_word: 0,
                seconds: 0,
                nanos: 0,
            },
            |c| c.current,
        );
        VisorAbciStateSnapshot {
            scheduled_freeze_height: self.state.hardfork_height,
            hardfork_version: self.state.inner.loader_seq,
            initial_height: self.state.inner.replay_initializer.initial_height,
            height: self.state.height(),
            consensus_time,
            wall_clock_time,
        }
    }

    /// Execute the root selector with every clock read fixed to `env.now`.
    pub fn select_end_of_block_root(
        &mut self,
        env: EndOfBlockSelectorEnv,
        compute_raw: impl FnOnce(&AbciState) -> Digest,
        serialize: impl FnOnce(&AbciState, CheckpointKind) -> Vec<u8>,
    ) -> Result<EndOfBlockSelectorReport, EndOfBlockSelectorError> {
        self.select_end_of_block_root_with_clock(
            env.chain_tag,
            env.aws_name,
            || env.now,
            compute_raw,
            serialize,
        )
        .map(|selection| selection.report)
    }

    /// Execute the offline root selector with independent wall-clock reads in #115 order.
    /// Both `0x5a07ec0` and `0x5a08720` call through GOT slot `0x64e0990` at four sites.
    /// A checkpoint samples the cleanup hour, the directory date if the hour is at least
    /// two, and the visor timestamp. Every successful plan outside mode 2 then samples
    /// the maintenance clock, including skipped blocks. A plan error or mode 2 takes
    /// no samples. The caller can use `cleanup_path_time` for local-date conversion.
    pub fn select_end_of_block_root_with_clock(
        &mut self,
        chain_tag: u8,
        aws_name: u8,
        mut now: impl FnMut() -> ClockWords,
        compute_raw: impl FnOnce(&AbciState) -> Digest,
        serialize: impl FnOnce(&AbciState, CheckpointKind) -> Vec<u8>,
    ) -> Result<TimedEndOfBlockSelection, EndOfBlockSelectorError> {
        let height = self.state.height();
        let plan = self
            .root_plan(height)
            .map_err(EndOfBlockSelectorError::Plan)?;
        let mut report = EndOfBlockSelectorReport {
            plan,
            raw_digest: None,
            checkpoint: None,
            periodic_cleanup: None,
            visor_snapshot: None,
            evm_maintenance_daily_tar: None,
        };
        let mut cleanup_path_time = None;
        if plan != RootPlan::Skip {
            let raw_digest = compute_raw(&self.state);
            publish_into(&mut self.local_raw_history, height, raw_digest);
            report.raw_digest = Some(raw_digest);

            if let RootPlan::Checkpoint(kind) = plan {
                let serialized_state = serialize(&self.state, kind);
                let linked_digest = compute_linked_l1_digest(&serialized_state, &raw_digest);
                // 0x5a080c1 and 0x5a08135. The second read precedes the gate at 0x1563fc0.
                let hour = calendar_hour_115(now().seconds)
                    .map_err(EndOfBlockSelectorError::CalendarHour)?;
                cleanup_path_time = (hour >= 2).then(&mut now);
                report.periodic_cleanup =
                    Some(periodic_cleanup_for_hour(hour, chain_tag, aws_name));
                // 0x5a08218 writes the visor's wall clock before linked history publication.
                report.visor_snapshot = Some(self.visor_abci_state_snapshot(now()));
                publish_into(&mut self.linked_history, height, linked_digest);
                report.checkpoint = Some(LinkedCheckpoint {
                    kind,
                    serialized_state,
                    height,
                    linked_digest,
                    raw_digest,
                });
            }
        }

        // 0x5a08384. Mode 2 has already exited at 0x5a07f2e in the target.
        if self.root_context_mode != 2 {
            report.evm_maintenance_daily_tar = self
                .check_evm_maintenance_due(now())
                .map_err(EndOfBlockSelectorError::CalendarHour)?;
        }
        Ok(TimedEndOfBlockSelection {
            report,
            cleanup_path_time,
        })
    }

    /// Re-evaluate the tracker against updated support using the same
    /// target as immediate vote admission.
    pub fn recheck_candidates(&mut self, support: &SupportContext) -> Vec<u64> {
        self.tracker
            .recheck_candidates_with_seal_target(support, self.seal_target)
    }

    /// Ordered checks in 0x5a07ec0. On a fixed-cadence height the first
    /// freeze check is bypassed, so mode 2 can return before the second.
    pub fn root_plan(&self, height: u64) -> Result<RootPlan, RootPlanError> {
        RootPlan::select(
            height,
            self.state.hardfork_height,
            self.root_context_mode == 2,
            self.state.periodic_root_cadence,
        )
    }

    /// Compatibility predicate for synthetic fixtures where zero disables the interval.
    pub fn root_cadence_matches(&self, height: u64) -> bool {
        matches!(
            self.root_plan(height),
            Ok(RootPlan::RawOnly | RootPlan::Checkpoint(_))
        )
    }

    fn validate_replay_inputs(&self, block: &EngineBlock) -> Result<(), BlockAdmissionError> {
        if self.state.inner.loader_seq != block.expected_loader_seq {
            return Err(BlockAdmissionError::LoaderSeqMismatch {
                state_seq: self.state.inner.loader_seq,
                block_seq: block.expected_loader_seq,
            });
        }
        if self.state.inner.copied_round != block.expected_copied_round {
            return Err(BlockAdmissionError::CopiedRoundMismatch {
                state_copied: self.state.inner.copied_round,
                block_copied: block.expected_copied_round,
            });
        }
        if let Some(actual) = self.state.restored_chain_tag
            && actual != crate::state::REQUIRED_REPLAY_CHAIN.tag()
        {
            return Err(BlockAdmissionError::RestoredChainMismatch { actual });
        }
        validate_digest_votes(&block.external_votes)
    }

    pub fn apply_block<F>(
        &mut self,
        block: &EngineBlock,
        support: &SupportContext,
        registry: &Registry,
        registry_context: u64,
        fallback_cpuid: F,
    ) -> Result<EngineBlockReport, BlockAdmissionError>
    where
        F: FnMut(&mut RootSelectorCell, usize) -> u64,
    {
        self.apply_block_with_root_source(
            block,
            support,
            registry,
            registry_context,
            |_| block.synthetic_local_root,
            fallback_cpuid,
        )
    }

    /// Apply a local fixture block with a deferred source for its reconstructed root.
    /// The source sees the updated state only on the post-comparison cadence path.
    pub fn apply_block_with_root_source<F, R>(
        &mut self,
        block: &EngineBlock,
        support: &SupportContext,
        registry: &Registry,
        registry_context: u64,
        root_source: R,
        fallback_cpuid: F,
    ) -> Result<EngineBlockReport, BlockAdmissionError>
    where
        F: FnMut(&mut RootSelectorCell, usize) -> u64,
        R: FnOnce(&AbciState) -> Option<Digest>,
    {
        validate_unfrozen(self.state.height(), self.state.hardfork_height)?;
        if block.new_round <= block.prev_round {
            return Err(BlockAdmissionError::NonAdvancingRound {
                prev_round: block.prev_round,
                new_round: block.new_round,
            });
        }
        if self.state.round() != block.prev_round {
            return Err(BlockAdmissionError::PrevRoundMismatch {
                state_round: self.state.round(),
                block_prev_round: block.prev_round,
            });
        }
        self.validate_replay_inputs(block)?;
        let scope = block_depth::BlockScope::enter(self.root_context_mode);

        self.state.advance_block(block.new_round);
        let votes = self.record_votes(block, support);
        drop(scope);
        let (mut report, _, _) =
            self.finish_block(block, votes, registry, registry_context, None, &[])?;
        self.publish_fixture_root(&mut report, root_source, fallback_cpuid);
        Ok(report)
    }

    fn record_votes(
        &mut self,
        block: &EngineBlock,
        support: &SupportContext,
    ) -> Vec<RecordVoteResult> {
        let mut vote_results = Vec::with_capacity(block.external_votes.len());
        for vote in &block.external_votes {
            let res = self
                .tracker
                .record_vote(vote, support, self.seal_target)
                .expect("digest vote tags checked before begin_block");
            vote_results.push(res);
        }
        vote_results
    }

    /// The first end-block vector supplies L1 heights. The second supplies
    /// ABCI rows. Each updates its own unsigned maximum before the sink runs.
    fn finish_block(
        &mut self,
        block: &EngineBlock,
        vote_results: Vec<RecordVoteResult>,
        registry: &Registry,
        registry_context: u64,
        prior_raw_height: Option<u64>,
        linked_heights: &[u64],
    ) -> Result<(EngineBlockReport, usize, usize), BlockAdmissionError> {
        let (rows, lines) =
            self.tracker
                .drain_eligible(&block.timer_eligible_heights, registry, registry_context);
        let mut report = EngineBlockReport {
            height: self.state.height(),
            round: self.state.round(),
            vote_results,
            quorum_sink_lines: Vec::new(),
            handoff: ReplayHandoff {
                sink_pairs: Vec::new(),
                comparisons: Vec::new(),
            },
            local_root: None,
        };
        // The finalizer returns its vectors even in mode 2, but the caller
        // jumps directly from the shared height check to the selector.
        if self.root_context_mode == 2 {
            self.shared_height = self.shared_height.wrapping_add(1);
            if self.shared_height != report.height {
                return Err(BlockAdmissionError::SharedHeightMismatch {
                    state: report.height,
                    observed: self.shared_height,
                });
            }
            return Ok((report, 0, 0));
        }
        self.linked_quorum_height = self
            .linked_quorum_height
            .max(linked_heights.iter().copied().max());
        self.raw_quorum_height = self
            .raw_quorum_height
            .max(prior_raw_height)
            .max(rows.iter().map(|row| row.height).max());
        self.quorum_sink_log.extend(lines.iter().cloned());
        report.quorum_sink_lines = lines;
        report.handoff = replay_handoff(&rows, &self.local_raw_history);
        if report.handoff.has_mismatch() {
            return Ok((report, 0, 0));
        }

        // 0x5a0584e, then 0x5a05ee3. An empty batch reuses the previous maxima.
        let linked = self
            .linked_quorum_height
            .map_or(0, |h| prune_through(&mut self.linked_history, h));
        let raw = self
            .raw_quorum_height
            .map_or(0, |h| self.prune_local_history_through(h));
        Ok((report, raw, linked))
    }

    fn publish_fixture_root(
        &mut self,
        report: &mut EngineBlockReport,
        root_source: impl FnOnce(&AbciState) -> Option<Digest>,
        fallback_cpuid: impl FnMut(&mut RootSelectorCell, usize) -> u64,
    ) {
        if !report.handoff.has_mismatch()
            && self.root_cadence_matches(report.height)
            && let Some(digest) = root_source(&self.state)
        {
            self.publish_successor(report, digest, fallback_cpuid);
        }
    }

    fn publish_successor(
        &mut self,
        report: &mut EngineBlockReport,
        digest: Digest,
        fallback_cpuid: impl FnMut(&mut RootSelectorCell, usize) -> u64,
    ) {
        let height = report.height;
        let trace = self.select_and_record_root(height, digest, fallback_cpuid);
        report.local_root = Some(
            RestoredRootReport {
                height,
                digest,
                selector: trace,
            }
            .into_successor(),
        );
    }

    /// Compute and retain the fixture's reconstructed H root before first replay.
    pub fn record_restored_root<F>(
        &mut self,
        rows: &[ReductionRow],
        fallback_cpuid: F,
    ) -> Result<Option<RestoredRootReport>, RestoredRootError>
    where
        F: FnMut(&mut RootSelectorCell, usize) -> u64,
    {
        let height = self.state.height();
        let start = self.state.inner.replay_initializer;
        if height != start.initial_height || self.state.round() != start.initial_round {
            return Err(RestoredRootError::ReplayAlreadyStarted);
        }
        if !self.root_cadence_matches(height) {
            return Ok(None);
        }
        let digest = compute_reduction_tree_root(rows).map_err(RestoredRootError::Encode)?;
        let selector = self.select_and_record_root(height, digest, fallback_cpuid);
        Ok(Some(RestoredRootReport {
            height,
            digest,
            selector,
        }))
    }

    /// Record a restored indexed tree and return its computed abci_hashes line
    /// when the cadence gate admits it. Formatting borrows the hash input so a
    /// different exchange tree cannot be attached to this result.
    pub fn record_restored_root_with_line<F>(
        &mut self,
        rows: &[ReductionRow],
        fallback_cpuid: F,
    ) -> Result<Option<(RestoredRootReport, String)>, RestoredRootError>
    where
        F: FnMut(&mut RootSelectorCell, usize) -> u64,
    {
        Ok(self.record_restored_root(rows, fallback_cpuid)?.map(|report| {
            let line = crate::abci_hash::computed_hash_line(report.height, &report.digest, rows);
            (report, line)
        }))
    }

    fn select_and_record_root<F>(
        &mut self,
        height: u64,
        digest: Digest,
        fallback_cpuid: F,
    ) -> SelectorTrace
    where
        F: FnMut(&mut RootSelectorCell, usize) -> u64,
    {
        let trace = select_root_impl(
            &mut self.selector_cell,
            |cell, _| cell.words[0],
            fallback_cpuid,
        );
        publish_into(&mut self.local_raw_history, height, digest);
        trace
    }

    /// Prune `local_raw_history` (`ctx + 0x400`) via `BTreeMap::split_off(&watermark.saturating_add(1))`
    /// matching `0x5a05ea1..0x5a05fbd` (`0x4de5ad0`) before `end_root_selector` (`0x5a07ec0`).
    /// Returns the number of entries evicted.
    pub fn prune_local_history_through(&mut self, verified_watermark: u64) -> usize {
        prune_through(&mut self.local_raw_history, verified_watermark)
    }

    /// Run the index-only fixture pipeline with a caller-supplied raw digest.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_pipeline<FBegin, FAction, FEnd, FCpuid>(
        &mut self,
        input: &ApplyBlockPipelineInput<'_>,
        support: &SupportContext,
        registry: &Registry,
        registry_context: u64,
        mut on_begin_block: FBegin,
        mut on_action: FAction,
        mut on_end_block: FEnd,
        fallback_cpuid: FCpuid,
    ) -> Result<ApplyBlockPipelineReport, ApplyBlockPipelineError>
    where
        FBegin: FnMut(u64),
        FAction: FnMut(usize),
        FEnd: FnMut(u64),
        FCpuid: FnMut(&mut RootSelectorCell, usize) -> u64,
    {
        let (mut pipeline, _) = self.execute_pipeline(
            input,
            support,
            registry,
            registry_context,
            None,
            |state| {
                on_begin_block(state.height());
                for index in 0..input.payload_actions as usize {
                    on_action(index);
                }
            },
            |state| {
                on_end_block(state.height());
                Vec::new()
            },
        )?;
        self.publish_fixture_root(
            &mut pipeline.engine_report,
            |_| input.block.synthetic_local_root,
            fallback_cpuid,
        );
        Ok(pipeline)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_pipeline(
        &mut self,
        input: &ApplyBlockPipelineInput<'_>,
        support: &SupportContext,
        registry: &Registry,
        registry_context: u64,
        incoming_clock: Option<ClockWords>,
        execute: impl FnOnce(&mut AbciState),
        finalize: impl FnOnce(&AbciState) -> Vec<u64>,
    ) -> Result<(ApplyBlockPipelineReport, usize), ApplyBlockPipelineError> {
        // Stage 1: 6 ordered pre-execution guards (`0x5a04ec3..0x5a04f59`)
        self.state
            .validate_apply_preconditions(
                input.block.prev_round,
                input.block.new_round,
                input.state_time,
                input.block_parent_time,
                input.header_actions,
                input.payload_actions,
                input.feature_version,
            )
            .map_err(ApplyBlockPipelineError::Precondition)?;
        self.validate_replay_inputs(input.block)
            .map_err(ApplyBlockPipelineError::Admission)?;
        let scope = block_depth::BlockScope::enter(self.root_context_mode);
        if let Some(incoming) = incoming_clock {
            let clocks = self
                .state
                .clocks
                .as_mut()
                .ok_or(ApplyBlockPipelineError::MissingRestoredClocks)?;
            let new_bucket = match &mut self.state.begin_block_logic_guard {
                Some(guard) => guard
                    .advance(incoming)
                    .ok_or(ApplyBlockPipelineError::ZeroBeginBlockPeriod)?,
                None => false,
            };
            clocks.advance_for_replay(incoming);
            // On a new bucket, 0x54bcc64 and 0x54bcce4 compare the stored
            // signed dates even when the incoming clock did not replace them.
            if new_bucket && (clocks.previous.date_word as i32) < (clocks.current.date_word as i32) {
                // The zero stores at 0x54bcd89 and 0x54bcd92 cover +0xb40/+0xb48.
                self.state.actions.checks = 0;
                self.state.actions.successful_checks = 0;
            }
        }
        self.state.advance_block(input.block.new_round);
        execute(&mut self.state);
        let votes = self.record_votes(input.block, support);
        let linked_heights = finalize(&self.state);
        drop(scope);
        let (report, evicted, linked) = self
            .finish_block(
                input.block,
                votes,
                registry,
                registry_context,
                input.prune_watermark,
                &linked_heights,
            )
            .map_err(ApplyBlockPipelineError::Admission)?;
        let mut stages = vec![
            ApplyBlockStage::PreGuards,
            ApplyBlockStage::BeginBlock,
            ApplyBlockStage::ExecuteActions,
            ApplyBlockStage::EndBlock,
        ];
        if self.root_context_mode != 2 {
            stages.extend([
                ApplyBlockStage::UpdateDigestQuorum,
                ApplyBlockStage::VerifyStateRoot,
            ]);
            if !report.handoff.has_mismatch() {
                stages.push(ApplyBlockStage::PruneHistory);
            }
        }
        Ok((
            ApplyBlockPipelineReport {
                stages,
                engine_report: report,
                pruned_history_entries: evicted,
            },
            linked,
        ))
    }

    /// Execute the prepared rows, compare earlier roots and produce the
    /// successor from a typed capture. The finalizer supplies the heights
    /// from the distinct L1 vector. The state pair comes from the restored
    /// state and the row count from the prepared slice. The serializer runs after
    /// raw publication, and its exact bytes accompany the linked digest.
    /// Apply groups through state.actions.execute_group in the execution callback.
    /// The vote slice is already routed. The state height and round, controlled
    /// by begin_block, must remain stable through these callbacks.
    ///
    /// A selector, encoding or serialization failure occurs after execution.
    /// As on the selected native path, completed effects are not rolled back.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_checkpoint_block<T>(
        &mut self,
        input: &CheckpointBlockInput<'_, T>,
        support: &SupportContext,
        registry: &Registry,
        registry_context: u64,
        execute: impl FnOnce(&mut AbciState, &[T]),
        finalize: impl FnOnce(&AbciState) -> Vec<u64>,
        capture: impl FnOnce(&AbciState) -> ReductionNode,
        serialize: impl FnOnce(&AbciState, CheckpointKind) -> std::io::Result<Vec<u8>>,
        fallback_cpuid: impl FnMut(&mut RootSelectorCell, usize) -> u64,
    ) -> Result<CheckpointBlockReport, CheckpointExecutionError> {
        let old_freeze = self.state.hardfork_height;
        let effective = ApplyBlockPipelineInput {
            block: input.block,
            state_time: (self.state.inner.loader_seq, self.state.inner.copied_round),
            block_parent_time: (
                input.block.expected_loader_seq,
                input.block.expected_copied_round,
            ),
            payload_actions: input.rows.len() as u64,
            header_actions: input.header_actions,
            feature_version: input.chain.tag(),
            prune_watermark: None,
        };
        let (mut pipeline, pruned_linked_entries) = self
            .execute_pipeline(
                &effective,
                support,
                registry,
                registry_context,
                input.incoming_clock,
                |state| execute(state, input.rows),
                finalize,
            )
            .map_err(CheckpointExecutionError::Pipeline)?;
        let report = &mut pipeline.engine_report;
        let publication = if report.handoff.has_mismatch() {
            None
        } else {
            self.capture_root(capture, serialize, fallback_cpuid)?
        };
        let (raw_hash_line, checkpoint) = match publication {
            Some(output) => {
                report.local_root = Some(output.raw.into_successor());
                (Some(output.raw_hash_line), output.checkpoint)
            }
            None => (None, None),
        };
        Ok(CheckpointBlockReport {
            freeze_changed: (!report.handoff.has_mismatch())
                .then_some(old_freeze != self.state.hardfork_height),
            pipeline,
            raw_hash_line,
            checkpoint,
            pruned_linked_entries,
        })
    }

    /// The constructor call at 0x5a0901f shares the block selector. At H
    /// there is no quorum comparison or block height advance.
    pub fn capture_restored_checkpoint(
        &mut self,
        capture: impl FnOnce(&AbciState) -> ReductionNode,
        serialize: impl FnOnce(&AbciState, CheckpointKind) -> std::io::Result<Vec<u8>>,
        fallback_cpuid: impl FnMut(&mut RootSelectorCell, usize) -> u64,
    ) -> Result<Option<RootPublication>, CheckpointExecutionError> {
        let start = self.state.inner.replay_initializer;
        if self.state.height() != start.initial_height || self.state.round() != start.initial_round
        {
            return Err(CheckpointExecutionError::ReplayAlreadyStarted);
        }
        self.capture_root(capture, serialize, fallback_cpuid)
    }

    fn capture_root(
        &mut self,
        capture: impl FnOnce(&AbciState) -> ReductionNode,
        serialize: impl FnOnce(&AbciState, CheckpointKind) -> std::io::Result<Vec<u8>>,
        fallback_cpuid: impl FnMut(&mut RootSelectorCell, usize) -> u64,
    ) -> Result<Option<RootPublication>, CheckpointExecutionError> {
        let height = self.state.height();
        let plan = self
            .root_plan(height)
            .map_err(CheckpointExecutionError::Plan)?;
        if plan == RootPlan::Skip {
            return Ok(None);
        }
        let tree = capture(&self.state);
        let digest =
            compute_reduction_node_root(&tree).map_err(CheckpointExecutionError::Encode)?;
        let raw_hash_line = AbciHashRecord {
            height,
            digest,
            tree: &tree,
        }
        .json_line();
        let selector = self.select_and_record_root(height, digest, fallback_cpuid);
        let raw = RestoredRootReport {
            height,
            digest,
            selector,
        };
        let checkpoint = if let RootPlan::Checkpoint(kind) = plan {
            let serialized_state = match serialize(&self.state, kind) {
                Ok(bytes) => bytes,
                Err(source) => {
                    return Err(CheckpointExecutionError::Serialize {
                        source,
                        raw_hash_line,
                    });
                }
            };
            let linked_digest = compute_linked_l1_digest(&serialized_state, &digest);
            publish_into(&mut self.linked_history, height, linked_digest);
            Some(LinkedCheckpoint {
                kind,
                serialized_state,
                height,
                linked_digest,
                raw_digest: digest,
            })
        } else {
            None
        };
        Ok(Some(RootPublication {
            raw,
            raw_hash_line,
            checkpoint,
        }))
    }

    /// Apply offline prepared rows, deriving the converted payload count from the rows.
    /// `input.payload_actions` is the legacy count for the index-only fixture entry point.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_block_pipeline_with_rows<T, FBegin, FAction, FEnd, FCpuid>(
        &mut self,
        input: &ApplyBlockPipelineInput<'_>,
        prepared_rows: &[T],
        support: &SupportContext,
        registry: &Registry,
        registry_context: u64,
        on_begin_block: FBegin,
        mut on_action: FAction,
        on_end_block: FEnd,
        fallback_cpuid: FCpuid,
    ) -> Result<ApplyBlockPipelineReport, ApplyBlockPipelineError>
    where
        FBegin: FnMut(u64),
        FAction: FnMut(usize, &T),
        FEnd: FnMut(u64),
        FCpuid: FnMut(&mut RootSelectorCell, usize) -> u64,
    {
        let row_input = ApplyBlockPipelineInput {
            payload_actions: prepared_rows.len() as u64,
            ..input.clone()
        };
        self.apply_block_pipeline(
            &row_input,
            support,
            registry,
            registry_context,
            on_begin_block,
            |index| on_action(index, &prepared_rows[index]),
            on_end_block,
            fallback_cpuid,
        )
    }
}

/// Exact chronological execution stages observed in `AbciEngine::apply_block` (`0x5a04e40..0x5a065f8`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplyBlockStage {
    PreGuards,
    BeginBlock,
    ExecuteActions,
    EndBlock,
    UpdateDigestQuorum,
    VerifyStateRoot,
    PruneHistory,
}

/// Inputs for `AbciEngine::apply_block_pipeline`.
#[derive(Clone, Debug)]
pub struct ApplyBlockPipelineInput<'a> {
    pub block: &'a EngineBlock,
    pub state_time: (u64, u64),
    pub block_parent_time: (u64, u64),
    pub header_actions: u64,
    pub payload_actions: u64,
    /// Fallback Locus `chn` tag for states without a compact image.
    pub feature_version: u8,
    /// Seed for the existing raw history maximum. Drained rows can advance it.
    pub prune_watermark: Option<u64>,
}

impl ApplyBlockPipelineInput<'_> {
    /// Use the decoded Locus `chn` value when constructing an offline replay input.
    pub fn with_restored_chain(mut self, chain: ChainName) -> Self {
        self.feature_version = chain.tag();
        self
    }
}

/// Error returned by `AbciEngine::apply_block_pipeline`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyBlockPipelineError {
    MissingRestoredClocks,
    /// Fixture rejection before mutation for an invalid compact DIV operand.
    ZeroBeginBlockPeriod,
    Precondition(ApplyBlockPreconditionError),
    Admission(BlockAdmissionError),
}

/// Structured result returned by `AbciEngine::apply_block_pipeline`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplyBlockPipelineReport {
    pub stages: Vec<ApplyBlockStage>,
    pub engine_report: EngineBlockReport,
    pub pruned_history_entries: usize,
}

/// Select the lowest checkpoint rows by height while retaining the newest `keep` rows.
/// Equal heights still occupy distinct entries in the count. Returns the selected
/// heights in ascending order for the offline fixture.
pub fn select_checkpoints_to_prune(mut heights: Vec<u64>, keep: usize) -> Vec<u64> {
    heights.sort_unstable();
    if heights.len() <= keep {
        return Vec::new();
    }
    let drop_count = heights.len() - keep;
    heights.into_iter().take(drop_count).collect()
}

/// Build the daily EVM checkpoint tar command after the selected rows and
/// both output paths are known (node #115: `0x38c40f0`).
///
/// A regular final tar suppresses work. The exclusion argument retains
/// both literal double quotes, so GNU tar includes nested `TAR_COMPLETE`
/// markers. Heights retain their supplied order and multiplicity.
/// This builds a command without running it.
pub fn build_daily_evm_tar_command(
    db_home: &Path,
    selected_heights: &[u64],
    temporary_archive: &Path,
    final_archive: &Path,
) -> Option<Command> {
    if selected_heights.is_empty() || final_archive.is_file() {
        return None;
    }
    let mut cmd = Command::new("tar");
    cmd.arg("--exclude=\"**/TAR_COMPLETE\"")
        .arg("-C")
        .arg(db_home.join("checkpoint"))
        .arg("-cf")
        .arg(temporary_archive)
        .args(selected_heights.iter().map(u64::to_string));
    Some(cmd)
}

/// Read-only decision after successful EVM tar creation and destination preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DailyEvmArchiveCompletion {
    /// A regular final archive remains in place.
    KeepFinal { remove_temporary: bool },
    /// The regular temporary file is eligible for the native move helper.
    PromoteTemporary,
    /// Neither path identifies a regular archive file.
    NoArchive,
}

impl DailyEvmArchiveCompletion {
    /// Finish a successful tar command using the previously classified paths.
    /// All three arms join the marker loop at 0x38c4d68, even on an ordinary
    /// removal or promotion error. A panic still stops the pass.
    pub fn finish_with_markers<E>(
        self,
        directories: &[&String],
        remove_temporary: impl FnOnce() -> Result<(), E>,
        promote_temporary: impl FnOnce() -> Result<(), E>,
        mark: impl FnMut(&str) -> Result<(), E>,
    ) {
        match self {
            Self::KeepFinal {
                remove_temporary: true,
            } => drop(remove_temporary()),
            Self::PromoteTemporary => drop(promote_temporary()),
            Self::KeepFinal {
                remove_temporary: false,
            }
            | Self::NoArchive => {}
        }

        mark_daily_evm_checkpoints(directories, mark);
    }
}

/// Classify the existing paths at the post-tar decision (`0x38c4cdf..0x38c4d55`).
/// This does not run tar or prepare, unlink or move any path.
pub fn plan_daily_evm_archive_completion(
    temporary: &Path,
    final_archive: &Path,
) -> DailyEvmArchiveCompletion {
    if final_archive.is_file() {
        DailyEvmArchiveCompletion::KeepFinal {
            remove_temporary: temporary.is_file(),
        }
    } else if temporary.is_file() {
        DailyEvmArchiveCompletion::PromoteTemporary
    } else {
        DailyEvmArchiveCompletion::NoArchive
    }
}

/// Return the `TAR_COMPLETE` member path below a supplied directory.
pub fn tar_complete_marker_path(dir: &Path) -> PathBuf {
    dir.join(TAR_COMPLETE_MARKER)
}

/// Format the daily EVM checkpoint tar path observed at `0x38c4478` (`.rodata 0x438f1b`):
/// `{home_dir}/data/daily_evm_checkpoints/{date_dir}/{name}_{suffix}.tar`.
pub fn daily_evm_checkpoint_tar_path(
    home_dir: &Path,
    date_dir: &str,
    name: &str,
    suffix: &str,
) -> PathBuf {
    home_dir
        .join(DAILY_EVM_CHECKPOINTS_SUBDIR)
        .join(date_dir)
        .join(format!("{name}_{suffix}.tar"))
}

mod block_depth;
pub use block_depth::block_execution_depth;
mod evm_checkpoint;
mod maintenance;
pub use maintenance::{EvmMaintenance, dispatch_evm_maintenance};
pub use evm_checkpoint::{EvmCheckpointEntry, select_evm_checkpoint_entries};

/// The two failed searches before the #115 archive filter call at 0x38c615e.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TarredCheckpointError {
    NoCheckpointFromYesterday,
    NoTarredCheckpoint,
}

/// Select prune candidates from rows in the archive caller's post-sort order.
/// The lookup tests decimal height keys in yesterday's collection. Probe
/// TAR_COMPLETE independently in both directions, even for a single row.
/// MARKED_FOR_DELETION bypasses the limits only after all three searches succeed.
pub fn select_tarred_evm_checkpoints(
    entries: Vec<EvmCheckpointEntry>,
    mut yesterday_contains: impl FnMut(&str) -> bool,
    is_file: impl Fn(&str) -> bool,
    on_straggler: impl FnMut(&EvmCheckpointEntry),
) -> Result<Vec<EvmCheckpointEntry>, TarredCheckpointError> {
    let upper_exclusive = entries
        .iter()
        .find(|row| yesterday_contains(&row.height.to_string()))
        .ok_or(TarredCheckpointError::NoCheckpointFromYesterday)?
        .height;
    let tar_complete =
        |row: &&EvmCheckpointEntry| is_file(&format!("{}/{TAR_COMPLETE_MARKER}", row.dir));
    let min_expected = entries
        .iter()
        .find(tar_complete)
        .ok_or(TarredCheckpointError::NoTarredCheckpoint)?
        .height;
    let max_inclusive = entries
        .iter()
        .rfind(tar_complete)
        .ok_or(TarredCheckpointError::NoTarredCheckpoint)?
        .height;

    Ok(evm_checkpoint::candidates(
        entries,
        &min_expected,
        &upper_exclusive,
        &max_inclusive,
        is_file,
        on_straggler,
    )
    .collect())
}

/// Classification of an EVM checkpoint directory by `0x3d5dca0` (`l1/src/abci/engine.rs:557`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvmCheckpointFilterOutcome {
    /// Regular marker skips the height checks and selects the row (`0x3d5ddaa`).
    SkippedMarkedForDeletion,
    /// Height `< min_expected`; flagged as `"straggler evm state checkpoint"` (`0x3d5ddf1..0x3d5de14`) and dropped.
    DroppedStraggler,
    /// Height satisfies `h < upper_exclusive && h >= min_expected && h <= max_inclusive` (`0x3d5de80..0x3d5de9b`).
    Retained,
    /// Height is outside `[min_expected, min(upper_exclusive - 1, max_inclusive)]` and dropped.
    DroppedOutOfWindow,
}

/// Evaluate the exact `0x3d5dca0` checkpoint filter predicate (`0x3d5dd85..0x3d5de9b`).
pub fn classify_evm_checkpoint_entry(
    checkpoint_dir: &Path,
    height: u64,
    min_expected: u64,
    upper_exclusive: u64,
    max_inclusive: u64,
) -> EvmCheckpointFilterOutcome {
    if checkpoint_dir.join(MARKED_FOR_DELETION_MARKER).is_file() {
        return EvmCheckpointFilterOutcome::SkippedMarkedForDeletion;
    }
    if height < min_expected {
        return EvmCheckpointFilterOutcome::DroppedStraggler;
    }
    if evm_checkpoint::in_window(height, min_expected, upper_exclusive, max_inclusive) {
        EvmCheckpointFilterOutcome::Retained
    } else {
        EvmCheckpointFilterOutcome::DroppedOutOfWindow
    }
}
