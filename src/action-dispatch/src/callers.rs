//! Normal returns of the #115 central router callers at 0x27048a0 and
//! 0x2c69220. append_handled and wrapped_handled connect decoded inputs
//! to shared admission and local handlers.
mod pending;
pub use pending::{PendingQueue, QueuedReply, WrappedReply};
mod wrapped;
pub use wrapped::{TimingDecision, WrappedResult};

use crate::{
    admission::MULTISIG_ARM_INDEX,
    aliases::AliasTable,
    selection::{ActionView, DispatchError},
};
use action_wire::{
    error_display::TAG_ACTION_ALREADY_EXPIRED,
    replay::{ActionWeight, BlockClock, ExpiryUsage},
    Address,
};
use std::collections::BTreeMap;

#[derive(Debug)]
pub struct CallerState {
    /// The optional count at +0/+8 advances after conversion.
    pub sequence: Option<u64>,
    /// +0x50 and +0x78, visible to the router during a counted call.
    pub dispatch_count: u64,
    pub dispatch_active: bool,
    pub clock: BlockClock,
    /// Weight at value +8 and time at +0x30 of the map at +0x968.
    pub usage: BTreeMap<Address, ExpiryUsage>,
}

/// The fields of a 0x148-byte input row consumed by 0x27048a0.
#[derive(Clone, Copy, Debug)]
pub struct StreamAction<'a> {
    pub expires_after: Option<u64>,
    pub action: ActionView<'a>,
    pub metadata: [u8; 16],
    pub user: Address,
    pub conversion: u8,
    pub context: Option<[u8; 32]>,
}

/// Logical 0x168-byte output. Only the fields written by the loop are exposed.
#[derive(Debug)]
pub struct Receipt<'a, R> {
    pub action: ActionView<'a>,
    pub reply: R,
    pub user: Address,
    pub metadata: [u8; 16],
    pub context: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug)]
pub struct WrappedAction<'a> {
    pub user: Address,
    pub action: ActionView<'a>,
    pub flag: u8,
    pub words: [u64; 2],
    pub context: Option<[u8; 32]>,
}

/// 0x2c69327..0x2c69416. The indexed alias is a separate argument.
/// This lookup does not go through the handler's override chain.
#[derive(Clone, Copy, Debug)]
pub struct Preflight<'a> {
    pub request: WrappedAction<'a>,
    pub effective: Address,
    /// Snapshot of the 64 bytes at exchange +0x3858.
    pub settings: [u8; 64],
}

fn weight(mut action: ActionView<'_>) -> Result<ActionWeight, DispatchError> {
    let mut signatures = ActionWeight::ONE;
    while action.arm()?.index == MULTISIG_ARM_INDEX {
        signatures = ActionWeight::from_record(action.bytes, Some(signatures))
            .ok_or(DispatchError::Truncated)?;
        action = *action.inner.ok_or(DispatchError::MissingInner)?;
    }
    let base = ActionWeight::from_record(action.bytes, None).ok_or(DispatchError::InvalidRows)?;
    Ok(base.multi_sig(signatures.get()))
}

impl CallerState {
    /// These two sites add the four extra units per unit of weight. Any
    /// earlier charge to the same address remains in the entry.
    fn expire(&mut self, user: Address, action: ActionView<'_>) -> Result<(), DispatchError> {
        let extra = weight(action)?.get().saturating_mul(4);
        let row = self.usage.entry(user).or_default();
        row.weight = row.weight.saturating_add(extra);
        row.last_charge = Some(self.clock);
        Ok(())
    }

    fn dispatch<'a, R>(
        &mut self,
        user: Address,
        action: ActionView<'a>,
        has_context: bool,
        route: impl FnOnce(&mut Self, Address, ActionView<'a>) -> Result<R, DispatchError>,
    ) -> Result<R, DispatchError> {
        if has_context {
            return route(self, user, action);
        }
        self.dispatch_count = self.dispatch_count.saturating_add(1);
        self.dispatch_active = true;
        let reply = route(self, user, action);
        self.dispatch_active = false;
        reply
    }

    /// 0x27048a0. Each converted reply, including an error, appends a row.
    /// Expiry is checked before the router and only for a present deadline.
    pub fn append<'a, T, R>(
        &mut self,
        rows: impl IntoIterator<Item = StreamAction<'a>>,
        output: &mut Vec<Receipt<'a, R>>,
        mut route: impl FnMut(&mut Self, Address, ActionView<'a>) -> Result<T, DispatchError>,
        mut convert: impl FnMut(Result<T, DispatchError>, u8) -> R,
    ) {
        for row in rows {
            let result = if row.expires_after.is_some_and(|t| t < self.clock.millis()) {
                self.expire(row.user, row.action)
                    .and(Err(DispatchError::Rejected(TAG_ACTION_ALREADY_EXPIRED)))
            } else {
                self.dispatch(row.user, row.action, row.context.is_some(), &mut route)
            };
            let reply = convert(result, row.conversion);
            self.sequence = Some(self.sequence.unwrap_or(0).saturating_add(1));
            output.push(Receipt {
                action: row.action,
                reply,
                user: row.user,
                metadata: row.metadata,
                context: row.context,
            });
        }
    }

    /// 0x2c69220. An immediate reply goes straight to the output. Only
    /// Ok(None) (tag 15) enters the router. A context takes the short
    /// return at 0x3bece0c before the rest of preflight can run.
    pub fn wrapped<'a, R>(
        &mut self,
        request: WrappedAction<'a>,
        aliases: &AliasTable<'_>,
        settings: [u8; 64],
        check: impl FnOnce(&mut Self, Preflight<'a>) -> Result<Option<R>, DispatchError>,
        route: impl FnOnce(&mut Self, Address, ActionView<'a>) -> Result<R, DispatchError>,
    ) -> Result<R, DispatchError> {
        let user = request.user;
        let effective = aliases
            .registered_owner(&user)
            .map_err(DispatchError::Alias)?
            .unwrap_or(user);
        if request.context.is_none() {
            let input = Preflight {
                request,
                effective,
                settings,
            };
            match check(self, input) {
                Ok(None) => {}
                Ok(Some(reply)) => return Ok(reply),
                Err(error) => {
                    if error == DispatchError::Rejected(TAG_ACTION_ALREADY_EXPIRED) {
                        self.expire(user, request.action)?;
                    }
                    return Err(error);
                }
            }
        }
        self.dispatch(user, request.action, request.context.is_some(), route)
    }
}

/// Keep typed payloads and the caller's conversion byte when a converter
/// still needs arguments or the continuation owns the downstream reply.
#[derive(Debug, PartialEq)]
pub enum StreamReply<R> {
    Success(crate::reply::SuccessReply),
    Error(crate::reply::ErrorReply),
    Unconverted {
        result: Result<crate::selection::HandlerResult<R>, DispatchError>,
        flag: u8,
    },
}

impl<R> StreamReply<R> {
    fn convert(
        result: Result<crate::selection::HandlerResult<R>, DispatchError>,
        flag: u8,
    ) -> Self {
        use crate::reply::{static_error_reply, SuccessReply};
        match &result {
            Ok(value) => {
                if let Some(reply) = SuccessReply::from_result(value, flag) {
                    return Self::Success(reply);
                }
            }
            Err(DispatchError::Rejected(tag)) => {
                if let Some(reply) = static_error_reply(*tag, flag) {
                    return Self::Error(reply);
                }
            }
            Err(_) => {}
        }
        Self::Unconverted { result, flag }
    }
}

/// The expiry comparison floors exchange +0x60 to milliseconds. Handlers
/// like 0x2c2cb40 read all three words, including the remaining nanoseconds.
fn handler_time(clock: BlockClock) -> Option<crate::set_referrer::Moment> {
    let y = (clock.date >> 13) - 1;
    let ordinal = (clock.date >> 4) & 511;
    let days = 365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + ordinal;
    if node115_daycount_date::node115_date_from_ce_days(days) != clock.date as u32 {
        return None;
    }
    crate::set_referrer::Moment::new(days, clock.seconds, clock.nanos)
}

impl CallerState {
    /// Run the decoded stream through shared admission, local handlers and
    /// known reply converters. The block clock replaces any supplied now.
    /// As in handle(), the continuation owns only the remaining handler work.
    pub fn append_handled<'a, R>(
        &mut self,
        rows: impl IntoIterator<Item = StreamAction<'a>>,
        output: &mut Vec<Receipt<'a, StreamReply<R>>>,
        gate: &mut crate::selection::Admission<'_>,
        mut context: crate::selection::HandlerContext,
        mut lookup: impl FnMut(u64, &[u8]) -> Result<usize, DispatchError>,
        mut continuation: impl FnMut(crate::selection::HandlerCall<'a>) -> R,
    ) {
        context.now = handler_time(self.clock);
        self.append(
            rows,
            output,
            |_, user, action| gate.handle(action, user, &context, &mut lookup, &mut continuation),
            StreamReply::convert,
        );
    }
}
