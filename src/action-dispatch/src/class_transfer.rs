//! User and system USD class transfers through the DEX 0 balance handoff.
use crate::{
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    selection::{load, ActionView, Admission, DispatchError, HandlerArgs, HandlerContext},
    transfers::parse_address,
};
use action_wire::Address;
use l1_shared::decimal_scaler::scale_usdc_w1;
use DispatchError::{Overflow, Rejected, SubAccountNotRegistered};

/// 0x44c83f0 splits at most once. Only a prefix followed by the separator
/// loses trailing whitespace, and address decoding precedes numeric parsing.
fn parse_amount(text: &str) -> Result<(u64, Option<Address>), DispatchError> {
    if text.is_empty() {
        return Err(Rejected(0x146));
    }
    let (amount, account) = match text.split_once("subaccount:") {
        Some((amount, user)) => (amount.trim_end(), Some(parse_address(user)?)),
        None => (text, None),
    };
    let units = scale_usdc_w1(HandlerContext::decimal(amount)?).map_err(Rejected)?;
    Ok((units, account))
}

impl Admission<'_> {
    pub(crate) fn class_transfer<'a>(
        &self,
        index: usize,
        action: &ActionView<'a>,
        original: Address,
        context: &HandlerContext,
    ) -> Result<HandlerArgs<'a>, DispatchError> {
        let (amount, account, flag) = if index == 51 {
            let (amount, requested) = parse_amount(action.text(8)?)?;
            if let Some(account) = requested {
                // 0x2398a6d always checks an explicit address, even the caller.
                if self.registered_owner(&account)? != Some(original) {
                    return Err(SubAccountNotRegistered {
                        caller: original,
                        account,
                    });
                }
            }
            (amount, requested.unwrap_or(original), 0x48)
        } else {
            let amount = load(action.bytes, 8, 8)?;
            if amount >= LIMIT {
                return Err(Overflow(amount));
            }
            (amount, original, 0x10)
        };
        context.check_transfer_class(&account)?;
        let to_perp = load(action.bytes, flag, 1)? as u8;
        if self.selector.sends_disabled {
            return Err(Rejected(0x108));
        }
        // Modes beyond 0 and 1 are not decoded boolean directions.
        if to_perp > 1 {
            return Err(DispatchError::InvalidReference(flag));
        }
        Ok(HandlerArgs::UsdClassTransfer {
            account,
            amount,
            direction: to_perp ^ 1,
        })
    }
}
