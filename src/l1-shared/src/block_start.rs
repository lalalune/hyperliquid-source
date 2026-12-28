//! Block-start transitions at node #115 0x2bdf270, 0x5483850 and 0x5483f50.
//! See RE-010-i3914-block-start-tip-5483f50/start.py. The boundary here is
//! the timed closure, the pending-row lookup, or the standalone return.

use crate::{
    agent_tracker::cmp_timestamp, agent_wire::AgentTimestamp, nonce_set::clock_to_unix_millis,
};

/// Mutable fields common to the three entries. The single round corresponds
/// to all three mirrored stores. Only 0x5483f50 has the additional tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockStart {
    pub current: AgentTimestamp,
    pub previous: AgentTimestamp,
    pub height: u64,
    pub round: u64,
    pub phase: Option<u64>,
    pub last_bucket: u64,
    pub tip: Option<(u64, AgentTimestamp)>,
}

/// Inputs read from the state before dispatching timed work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockGuard {
    pub period_ms: u64,
    pub chain: u8,
    pub stop_height: u64,
    /// The three begin functions test bit zero. Other call sites can
    /// use a different test for this same byte.
    pub stop_switch: u8,
}

/// Arguments captured with the state for a newly entered bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeginWork {
    pub incoming: AgentTimestamp,
    pub before: AgentTimestamp,
    pub flag: bool,
}

/// Rust reports the two observed stops and preserves preceding stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockStartError {
    SimulatedPanic,
    ZeroPeriod,
}

impl BlockStart {
    /// Advance to the first domain call. When this returns `Some`, phase
    /// remains cleared at the timed work boundary. On `None`, the step
    /// wrappers use `current` as the pending-row cutoff.
    pub fn advance(
        &mut self,
        guard: BlockGuard,
        incoming: AgentTimestamp,
        round: u64,
        flag: bool,
    ) -> Result<Option<BeginWork>, BlockStartError> {
        let before = self.current;
        if cmp_timestamp(incoming, before).is_gt() {
            self.previous = before;
            self.current = incoming;
        }
        self.height = self.height.saturating_add(1);
        self.phase = None;
        self.round = round;
        if guard.stop_switch & 1 != 0 && self.height == guard.stop_height && guard.chain != 3 {
            return Err(BlockStartError::SimulatedPanic);
        }

        // The tip and bucket both use the argument even when the stored
        // clock was already later (0x5484024..0x548410c).
        if let Some(tip) = &mut self.tip {
            *tip = (self.height, incoming);
        }
        let (date, seconds, nanos) = incoming.raw_packed();
        let millis = clock_to_unix_millis((date as i32) >> 13, (date >> 4) & 511, seconds, nanos);
        let bucket = millis
            .checked_div(guard.period_ms)
            .ok_or(BlockStartError::ZeroPeriod)?;
        if bucket > self.last_bucket {
            self.last_bucket = bucket;
            Ok(Some(BeginWork {
                incoming,
                before,
                flag,
            }))
        } else {
            self.phase = Some(0);
            Ok(None)
        }
    }
}
