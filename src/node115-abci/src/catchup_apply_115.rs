//! Non-validator catch-up in the node #115 poll at 0x2b1df60.
//!
//! The poll supplies mode 2 to 0x2d275d0 and repeatedly calls 0x2d23610
//! through 0x2774590. Both the constructor and each successful block run
//! the freeze check in 0x2d25620. This mode exits before publishing a root,
//! processing quorums or sampling the maintenance clock.

use std::sync::Arc;

use crate::{
    apply_block_115::{EndBlockHookOutput, REPLAY_CONTEXT_MODE},
    engine::{AbciEngine, ChainName, RootPlanError},
    state::{AbciState, ApplyBlockPreconditionError, ClockWords},
};

// The same small-map and equal-length join used by the #115 evidence
// probes. Keep these private to the caller, like state::diagnostic's
// projection of base::limited_display.
#[path = "../../node115-base/src/zip_equal.rs"]
mod join;
#[allow(dead_code)]
#[path = "../../node115-base/src/l1_map.rs"]
mod l1_map;

/// Borrowed 40-byte header rows. Each 32-byte key travels with the already
/// checked batch until its vector of outcomes is available.
pub struct CatchupBlock115<'a, Batch, Prior> {
    pub round: u64,
    pub parent_round: u64,
    pub parent_time: (u64, u64),
    pub clock: ClockWords,
    pub headers: &'a [([u8; 32], Arc<Batch>)],
    /// The high-bit niche in a payload descriptor stops the zip at 0x2d239c3.
    pub checks: Vec<Option<Vec<Prior>>>,
}

/// Operations outside the catch-up caller, in their native invocation order.
/// Implementations own the pending queue and any other exchange state omitted
/// from the compact projection. No filesystem or network effects are implicit.
pub trait CatchupExecutor115 {
    type Batch;
    type Prior;
    type Pending;
    type Receipt;
    type Outcome;

    /// Timed work inside 0x2bdf270, only when the incoming time advances the guard.
    fn begin_bucket(&mut self, state: &mut AbciState, incoming: ClockWords, previous: ClockWords);

    /// Queue +0x40c0, using the *stored* clock after the begin work.
    fn take_pending(&mut self, cutoff: ClockWords) -> Vec<Self::Pending>;
    fn apply_pending(&mut self, state: &mut AbciState, row: Self::Pending) -> Self::Receipt;

    /// 0x22ed710. Return one result vector per input, in the original order.
    fn execute(
        &mut self,
        state: &mut AbciState,
        batches: Vec<(&Self::Batch, Vec<Self::Prior>)>,
    ) -> Vec<Vec<Self::Outcome>>;

    /// 0x22ed900. The end worker receives the replay flag set on this route.
    fn end_block(&mut self, state: &mut AbciState) -> EndBlockHookOutput;
}

/// The first two vectors and the end worker's three descriptors are returned
/// intact. The optional checkpoint is always absent in this mode.
#[derive(Debug, Eq, PartialEq)]
pub struct CatchupResult115<Receipt, Outcome> {
    pub pending: Vec<Receipt>,
    pub groups: Vec<([u8; 32], Vec<Outcome>)>,
    pub end: EndBlockHookOutput,
    pub freeze_changed: bool,
}

/// A failed guard leaves the exchange unchanged. Failures later in application
/// expose the stores made before the failing check, with no rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatchupError115 {
    Guard(ApplyBlockPreconditionError),
    /// Legacy height-only fixtures cannot supply the pending cutoff.
    MissingStoredClock,
    /// No bucket parameters were decoded from the fixture.
    MissingBeginGuard,
    ZeroBeginPeriod,
    OutcomeCount {
        expected: usize,
        actual: usize,
    },
    ReplayHeight {
        height: u64,
        counter: u64,
    },
    EndStep(RootPlanError),
}

/// The poll owns its exchange and advances the shared height one step at a
/// time. This uses the engine's single-owner projection of the atomic counter.
pub struct CatchupEngine115 {
    inner: AbciEngine,
    chain: ChainName,
}

impl CatchupEngine115 {
    /// 0x2b1e18c..0x2b1e1f8 supplies the state, initial height and two zero
    /// flags to 0x2d275d0. A decoded chain tag takes precedence at admission.
    pub fn new(state: AbciState, chain: ChainName) -> Result<Self, RootPlanError> {
        let initial = ClockWords {
            date_word: 0xf6401a,
            seconds: 0,
            nanos: 0,
        };
        let inner = AbciEngine::new(state)
            .with_root_context_mode(REPLAY_CONTEXT_MODE as u32)
            .with_evm_maintenance_state(initial, false);
        // At 0x2d2766f mode 2 can still reject a past freeze on a non-periodic height.
        inner.root_plan(inner.state.height())?;
        Ok(Self { inner, chain })
    }

    pub fn engine(&self) -> &AbciEngine {
        &self.inner
    }

    /// The poll transfers the exchange and drops the engine's other fields.
    pub fn into_state(self) -> AbciState {
        self.inner.state
    }

    /// Apply one block on the route selected by the catch-up constructor.
    pub fn apply<E: CatchupExecutor115>(
        &mut self,
        block: CatchupBlock115<'_, E::Batch, E::Prior>,
        executor: &mut E,
    ) -> Result<CatchupResult115<E::Receipt, E::Outcome>, CatchupError115> {
        let state = &mut self.inner.state;
        let initial_freeze = state.hardfork_height;
        state
            .validate_apply_preconditions(
                block.parent_round,
                block.round,
                (state.inner.loader_seq, state.inner.copied_round),
                block.parent_time,
                block.headers.len() as u64,
                block.checks.len() as u64,
                self.chain.tag(),
            )
            .map_err(CatchupError115::Guard)?;

        // Begin-block updates precede the quotient check. Height saturates,
        // whereas the distinct replay counter at the end wraps.
        let clocks = state
            .clocks
            .as_mut()
            .ok_or(CatchupError115::MissingStoredClock)?;
        let guard = state
            .begin_block_logic_guard
            .as_mut()
            .ok_or(CatchupError115::MissingBeginGuard)?;
        let previous = clocks.current;
        clocks.advance_for_replay(block.clock);
        state.inner.height = state.inner.height.saturating_add(1);
        state.actions.index_tag = 0;
        state.inner.round = block.round;
        if guard
            .advance(block.clock)
            .ok_or(CatchupError115::ZeroBeginPeriod)?
        {
            executor.begin_bucket(state, block.clock, previous);
        }
        state.actions.begin();
        let cutoff = state
            .clocks
            .ok_or(CatchupError115::MissingStoredClock)?
            .current;
        let pending = executor
            .take_pending(cutoff)
            .into_iter()
            .map(|row| executor.apply_pending(state, row))
            .collect();

        // At 0x2d23a58 the worker borrows the Arc payload. Neither vector
        // takes ownership of the header allocation.
        let mut batches = Vec::with_capacity(block.headers.len());
        let mut indexed = Vec::with_capacity(block.headers.len());
        for (index, ((key, batch), checks)) in block.headers.iter().zip(block.checks).enumerate() {
            let Some(checks) = checks else { break };
            indexed.push((*key, index as u64));
            batches.push((batch.as_ref(), checks));
        }
        let outcomes = executor.execute(state, batches);
        if indexed.len() != outcomes.len() {
            // 0x26a1eb3 reaches the length assertion before constructing Zip.
            return Err(CatchupError115::OutcomeCount {
                expected: indexed.len(),
                actual: outcomes.len(),
            });
        }
        let mut ordered = l1_map::L1Map::new();
        for ((key, index), rows) in join::zip_equal(indexed, outcomes) {
            ordered.insert(index, (key, rows));
        }
        // 0x236eaa0 consumes in key order and discards the numeric key.
        let groups = match ordered {
            l1_map::L1Map::Small(rows) => rows.into_iter().map(|(_, v)| v).collect(),
            l1_map::L1Map::Large(tree) => tree.into_values().collect(),
        };

        let end = executor.end_block(state);
        let height = state.height();
        self.inner.shared_height = self.inner.shared_height.wrapping_add(1);
        if self.inner.shared_height != height {
            return Err(CatchupError115::ReplayHeight {
                height,
                counter: self.inner.shared_height,
            });
        }
        self.inner
            .root_plan(height)
            .map_err(CatchupError115::EndStep)?;
        let freeze_changed = initial_freeze != self.inner.state.hardfork_height;
        Ok(CatchupResult115 {
            pending,
            groups,
            end,
            freeze_changed,
        })
    }
}
