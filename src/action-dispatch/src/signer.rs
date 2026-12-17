//! RE-010 arm 60, 0x2c172e0 -> 0x3c3c260. See RE-010-node115-signer-handler.
use crate::{
    accounts::{staking_time, AccountState},
    selection::{load, DispatchError, HandlerContext, HandlerResult},
};
use action_wire::Address;
use node115_daycount_date::node115_date_from_ce_days;
use node115_staking::{JailingAction, JailingError, JailingTime};

// The native word orders dates by signed year then ordinal. Convert it to
// the CE days used by the staking clock, rejecting malformed detached inputs.
fn deadline(payload: &[u8]) -> Result<JailingTime, DispatchError> {
    let date = load(payload, 0x18, 4)? as u32;
    let seconds = load(payload, 0x1c, 4)? as u32;
    let nanos = load(payload, 0x20, 4)? as u32;
    let y = (date as i32 >> 13) - 1;
    let days = y * 365 + y.div_euclid(4) - y.div_euclid(100)
        + y.div_euclid(400)
        + ((date >> 4) & 511) as i32;
    if date == 0
        || node115_date_from_ce_days(days) != date
        || seconds >= 86_400
        || nanos >= 1_000_000_000
    {
        return Err(DispatchError::InvalidJailTime);
    }
    Ok(JailingTime::new(days, seconds, nanos))
}

impl AccountState {
    pub(crate) fn signer<R>(
        &mut self,
        original: Address,
        payload: &[u8],
        context: &HandlerContext,
    ) -> Result<HandlerResult<R>, DispatchError> {
        if !context.signers.contains(&(context.mode_b9a, original)) {
            return Err(DispatchError::Rejected(0x99));
        }
        match *payload.first().ok_or(DispatchError::Truncated)? {
            0 => self
                .jailing
                .apply_action(
                    original,
                    staking_time(context)?,
                    JailingAction::ManualUnjail,
                    false,
                )
                .map_err(|error| match error {
                    JailingError::JailedUntil(t) => DispatchError::JailedUntil(t),
                    other => DispatchError::Rejected(other.status_code()),
                })?,
            1 => {
                self.jailing.jail_validator(
                    original,
                    None,
                    context.self_jail_blocked.contains(&original),
                );
            }
            2 => {
                let until = deadline(payload)?;
                let target = payload[1..21].try_into().unwrap();
                if let Some(weights) = &context.jail_weights {
                    self.jailing
                        .vote_to_jail(original, target, until, Some(weights));
                }
            }
            // Native code assumes a constructed three-variant action.
            tag => return Err(DispatchError::InvalidSignerAction(tag)),
        }
        Ok(HandlerResult::Success)
    }
}
