use super::{handler_time, CallerState, Preflight, WrappedAction, TAG_ACTION_ALREADY_EXPIRED};
use crate::{
    aliases::AliasTable,
    selection::{Admission, DispatchError, HandlerCall, HandlerContext, HandlerResult},
};
use action_wire::replay::BlockClock;

#[derive(Debug, PartialEq, Eq)]
pub enum TimingDecision {
    Direct,
    Expired(BlockClock),
    Deferred(BlockClock),
}

impl Preflight<'_> {
    /// 0x3becf7a..0x3bed271, after the context bypass. Ordinary block
    /// clocks and finite nonnegative timing inputs are assumed.
    pub fn timing(&self, clock: BlockClock, scale: f64) -> Result<TimingDecision, DispatchError> {
        let delay = self.scaled_delay(scale)?;
        if delay <= 0.0 {
            return Ok(TimingDecision::Direct);
        }
        let (days, seconds, nanos) = handler_time(clock)
            .ok_or(DispatchError::MissingTime)?
            .parts();
        let delta = std::time::Duration::try_from_secs_f64(delay)
            .map_err(|_| DispatchError::MissingTime)?
            .as_nanos()
            .min(i64::MAX as u128) as u64;
        let total = seconds as u64 * 1_000_000_000 + nanos as u64 + delta;
        let secs = total / 1_000_000_000;
        let date = node115_daycount_date::node115_date_from_ce_days(days + (secs / 86400) as i32);
        let due = if date == 0 {
            // 0x4679d0..0x4679dc
            BlockClock {
                date: 2147473118,
                seconds: 86399,
                nanos: 999999999,
            }
        } else {
            BlockClock {
                date: date as i32,
                seconds: (secs % 86400) as u32,
                nanos: (total % 1_000_000_000) as u32,
            }
        };
        let [present, deadline] = self.request.words;
        Ok(if present != 0 && deadline < due.millis() {
            TimingDecision::Expired(due)
        } else {
            TimingDecision::Deferred(due)
        })
    }
}

#[derive(Debug)]
pub enum WrappedResult<'a, R> {
    Handled(HandlerResult<R>),
    /// The pending insertion at 0x3bed271. The queue and tag 13 reply
    /// are downstream of this boundary.
    Deferred {
        input: Preflight<'a>,
        due: BlockClock,
    },
}

impl CallerState {
    /// The update hook models 0x3bece4c and supplies state +0x70 after
    /// that call. A present context skips the update and delay calculation.
    #[allow(clippy::too_many_arguments)]
    pub fn wrapped_handled<'a, R>(
        &mut self,
        request: WrappedAction<'a>,
        settings: [u8; 64],
        gate: &mut Admission<'_>,
        context: HandlerContext,
        update: impl FnOnce(action_wire::Address, BlockClock) -> f64,
        lookup: impl FnOnce(u64, &[u8]) -> Result<usize, DispatchError>,
        continuation: impl FnOnce(HandlerCall<'a>) -> R,
    ) -> Result<WrappedResult<'a, R>, DispatchError> {
        self.wrapped_with_entry(
            request,
            settings,
            gate,
            context,
            update,
            lookup,
            continuation,
            |_| {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn wrapped_with_entry<'a, R>(
        &mut self,
        request: WrappedAction<'a>,
        settings: [u8; 64],
        gate: &mut Admission<'_>,
        mut context: HandlerContext,
        update: impl FnOnce(action_wire::Address, BlockClock) -> f64,
        lookup: impl FnOnce(u64, &[u8]) -> Result<usize, DispatchError>,
        continuation: impl FnOnce(HandlerCall<'a>) -> R,
        entry: impl FnOnce(action_wire::Address),
    ) -> Result<WrappedResult<'a, R>, DispatchError> {
        let aliases = AliasTable { ..gate.aliases };
        self.wrapped(
            request,
            &aliases,
            settings,
            |caller, input| {
                let scale = update(input.effective, caller.clock);
                let decision = input.timing(caller.clock, scale)?;
                // 0x3bed01c precedes the deadline check, even on expiry.
                if decision != TimingDecision::Direct {
                    entry(input.request.user);
                }
                match decision {
                    TimingDecision::Direct => Ok(None),
                    TimingDecision::Expired(_) => {
                        Err(DispatchError::Rejected(TAG_ACTION_ALREADY_EXPIRED))
                    }
                    TimingDecision::Deferred(due) => {
                        Ok(Some(WrappedResult::Deferred { input, due }))
                    }
                }
            },
            |caller, user, action| {
                context.now = handler_time(caller.clock);
                context.order_delay = Some(Preflight::config(&settings));
                gate.handle(action, user, &context, lookup, continuation)
                    .map(WrappedResult::Handled)
            },
        )
    }
}
