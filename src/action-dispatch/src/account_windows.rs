//! Shared keyed windows at 0x239e390. Both 24-byte windows are modified
//! before admission, including on the error path.
use crate::selection::{DispatchError, HandlerContext};
use action_wire::Address;
use node115_modify_window_admission::{update_pair, PackedTime, Window};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub periods_ms: [u64; 2],
    pub maxima: [u64; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub windows: [Window; 2],
    pub accepted: u64,
    /// Attempts at +0x38 in the user row and +0xab0 in exchange.
    pub moves: u64,
}

impl Default for Record {
    fn default() -> Self {
        // 0x26f719e..0x26f71d3.
        Self {
            windows: [Window {
                count: 0,
                time: PackedTime {
                    year_ordinal_flags: 0xf6401a,
                    seconds: 0,
                    nanos: 0,
                },
            }; 2],
            accepted: 0,
            moves: 0,
        }
    }
}

#[derive(Debug, Default)]
pub struct State {
    /// Exchange +0x9b0 keyed by the original user, and total at +0xaa8.
    pub users: BTreeMap<Address, Record>,
    pub accepted: u64,
    /// Attempts at +0x38 in the user row and +0xab0 in exchange.
    pub moves: u64,
}

impl State {
    /// None takes the direct path. Some(class) continues through 0x2a88af0.
    pub fn check(
        &mut self,
        user: Address,
        ctx: &HandlerContext,
    ) -> Result<Option<u8>, DispatchError> {
        use DispatchError::{InvalidAccountPeriod, InvalidReference, MissingTime, Rejected};
        let class = *ctx
            .transfer_classes
            .get(&user)
            .ok_or(InvalidReference(0x3c))?;
        let direct = match class {
            0..=2 => true,
            4 => ctx.flag_7b8,
            _ => ctx.flag_7b9,
        };
        if direct {
            return Ok(None);
        }
        let limits = ctx.account_limits.ok_or(InvalidReference(0x728))?;
        let (days, seconds, nanos) = ctx.now.ok_or(MissingTime)?.parts();
        let now = PackedTime {
            year_ordinal_flags: node115_daycount_date::node115_date_from_ce_days(days),
            seconds,
            nanos,
        };
        if limits.periods_ms.contains(&0) {
            return Err(InvalidAccountPeriod);
        }
        let record = self.users.entry(user).or_default();
        if !update_pair(&mut record.windows, now, limits.periods_ms, limits.maxima)
            .map_err(|_| InvalidAccountPeriod)?
        {
            return Err(Rejected(0x186));
        }
        record.accepted = record.accepted.saturating_add(1);
        self.accepted = self.accepted.saturating_add(1);
        Ok(Some(class))
    }
}
