//! Market traversal inside the #115 cancellation visitors.
use super::scheduled::{Cancellation, Destination};
use crate::schedule_cancel::Address;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MissingMarket(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visit {
    /// First argument indexes the vector of 0x120-byte market records.
    Market(usize, Address, u8),
    /// Receives the original selector even for a perpetual market.
    Triggers(Option<u64>, Address),
}

impl Destination {
    /// Call once per book, before applying that book's accumulated output.
    /// Scheduled expiry supplies None. A selected perpetual market uses the
    /// local remainder, whereas spot checks the full unsigned index.
    pub fn visit_markets(
        self,
        cancel: Cancellation,
        selected: Option<u64>,
        count: usize,
        mut visit: impl FnMut(Visit),
    ) -> Result<(), MissingMarket> {
        let mut market = |index| visit(Visit::Market(index, cancel.user, cancel.reason));
        if let Some(asset) = selected {
            let index = match self {
                Self::Perpetual(_) => asset % 10_000,
                Self::Spot => asset,
            };
            if index >= count as u64 {
                return Err(MissingMarket(index));
            }
            market(index as usize);
        } else {
            for index in 0..count {
                market(index);
            }
        }
        if cancel.remove_triggers {
            visit(Visit::Triggers(selected, cancel.user));
        }
        Ok(())
    }
}
