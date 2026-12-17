//! #115 transfer handlers after shared admission. Amounts are in token units
//! at 0x2bfd360 and 0x2c343b0. UsdSend still passes text to 0x2bfb080.
use crate::{
    admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT,
    checks::{AdmissionKey, Selection},
    selection::{load, ActionView, Admission, DispatchError, HandlerContext, SelectorState},
};
use action_wire::Address;
use l1_shared::decimal_scaler::{
    decimal_from_f64, scale_decimal_to_u64, scale_usdc_w1, Decimal96, ScalerMode,
    TAG_F64_PARSE_REFUSED,
};
use rust_decimal::Decimal;
use DispatchError::{InvalidReference, Overflow, Rejected, Truncated};

/// The collector at 0x451e890 passes a 48-byte iterator to 0x3dd26a0.
/// It yields the token first, then filters the two optional endpoints.
/// Duplicate DEX keys survive until the ordered set is built.
#[inline]
pub(crate) fn keys(token: usize, from: Option<usize>, to: Option<usize>) -> Selection {
    let endpoints = std::iter::once(from).chain(std::iter::once(to));
    std::iter::once(AdmissionKey::Token(token))
        .chain(endpoints.filter_map(|dex| dex.map(AdmissionKey::Dex)))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transfer<'a> {
    /// The first string is cloned before checking the second.
    Usd {
        destination: String,
        amount: &'a str,
        time: u64,
    },
    /// 0x2c037a0 forwards the chosen account to DEX zero. The amount
    /// is in six-decimal units even when the source balance is spot.
    UsdClass {
        account: Address,
        amount: u64,
        to_perp: bool,
    },
    /// SpotSend and SystemSpotSend carry the original caller.
    Spot {
        destination: Address,
        token: usize,
        amount: u64,
        time: Option<u64>,
    },
    /// 0x2c034fa passes these ordered endpoints and no timestamp.
    /// On a withdrawal the sub-account is the sender.
    SubAccountSpot {
        from: Address,
        to: Address,
        token: usize,
        amount: u64,
    },
    /// None for either DEX denotes spot. The agent check does not replace
    /// the original caller, destination or optional sub-account in the request.
    Asset {
        from: Option<usize>,
        to: Option<usize>,
        token: usize,
        amount: u64,
        destination: Address,
        sub_account: Option<Address>,
        nonce: Option<u64>,
    },
}

/// 0x150d640 strips a lowercase 0x and takes the final 40 bytes. Extra
/// characters must all be ASCII zero. The nested decoder at 0x5c4dab0
/// must produce 20 bytes, leaving no room for whitespace in the suffix.
pub fn parse_address(text: &str) -> Result<Address, DispatchError> {
    let invalid = Rejected(0xbb);
    let digits = text.strip_prefix("0x").unwrap_or(text).as_bytes();
    let (padding, body) = digits.split_at(digits.len().checked_sub(40).ok_or(invalid)?);
    if !padding.iter().all(|&b| b == b'0') {
        return Err(invalid);
    }
    let nibble = |b: u8| (b as char).to_digit(16).ok_or(invalid);
    let mut result = [0; 20];
    for (out, pair) in result.iter_mut().zip(body.chunks_exact(2)) {
        *out = ((nibble(pair[0])? << 4) | nibble(pair[1])?) as u8;
    }
    Ok(result)
}

impl HandlerContext {
    fn transfer_class(&self, user: &Address) -> Result<u8, DispatchError> {
        self.transfer_classes
            .get(user)
            .copied()
            .ok_or(InvalidReference(0x3c))
    }

    pub(crate) fn check_transfer_class(&self, user: &Address) -> Result<(), DispatchError> {
        match self.transfer_class(user)? {
            0..=2 => Ok(()),
            4 if self.flag_7b8 => Ok(()),
            4 => Err(Rejected(0x185)),
            _ if self.flag_7b9 => Ok(()),
            _ => Err(Rejected(0x185)),
        }
    }

    /// Decimal stage at 0x43099f0, also used before the independent
    /// five-decimal precision guard in UserOutcome.
    pub(crate) fn decimal(text: &str) -> Result<Decimal96, DispatchError> {
        Ok(match Decimal::from_str_exact(text) {
            Ok(value) => Decimal96 {
                negative: value.is_sign_negative(),
                scale: value.scale() as u8,
                mantissa: value.mantissa().unsigned_abs(),
            },
            Err(_) => {
                let f = text
                    .parse::<f64>()
                    .map_err(|_| Rejected(TAG_F64_PARSE_REFUSED))?;
                decimal_from_f64(f).map_err(Rejected)?
            }
        })
    }

    /// 0x3c4a730 rejects zero before exact scaling. 0x2c00460 instead
    /// requests tolerant scaling and forwards zero to 0x2bfd360.
    pub(crate) fn units(
        &self,
        text: &str,
        token: usize,
        mode: ScalerMode,
    ) -> Result<u64, DispatchError> {
        let decimal = Self::decimal(text)?;
        if mode == ScalerMode::Exact && decimal.mantissa == 0 {
            return Err(Rejected(0x172));
        }
        let digits = *self
            .token_decimals
            .get(&token)
            .ok_or(InvalidReference(0x49))?;
        let units = scale_decimal_to_u64(decimal, mode, digits).map_err(Rejected)?;
        Ok(units.value)
    }
}

impl Admission<'_> {
    pub(crate) fn transfer<'a>(
        &self,
        index: usize,
        action: &ActionView<'a>,
        original: Address,
        ctx: &HandlerContext,
    ) -> Result<Transfer<'a>, DispatchError> {
        let word = |at| load(action.bytes, at, 8);
        let address = |at: usize| -> Result<Address, DispatchError> {
            Ok(action
                .bytes
                .get(at..at + 20)
                .ok_or(Truncated)?
                .try_into()
                .unwrap())
        };
        let name = |at| {
            // Arm 33 first resolves the token after the ownership check.
            // The other paths have already looked it up during selection.
            let token = action.text(at)?;
            if self.selector.sends_disabled {
                return Err(Rejected(0x108));
            }
            self.selector
                .token_names
                .get(token.as_bytes())
                .copied()
                .ok_or(Rejected(0x107))
        };
        let bounded = |at| {
            let n = word(at)?;
            if n >= LIMIT {
                Err(Overflow(n))
            } else {
                Ok(n)
            }
        };
        Ok(match index {
            29 => {
                ctx.check_transfer_class(&original)?;
                let destination = parse_address(action.text(8)?)?;
                let token = name(0x20)?;
                let amount = action.text(0x38)?;
                let time = Some(word(0x70)?);
                Transfer::Spot {
                    destination,
                    token,
                    amount: ctx.units(amount, token, ScalerMode::Tolerant)?,
                    time,
                }
            }
            33 => {
                if self.selector.sends_disabled {
                    return Err(Rejected(0x108));
                }
                ctx.check_transfer_class(&original)?;
                let account = address(0x38)?;
                ctx.check_transfer_class(&account)?;
                // 0x2c032c0 uses direction only to order the endpoints.
                // The lookup always uses the sub-account and original caller.
                let (from, to) = if load(action.bytes, 0x4c, 1)? == 0 {
                    (account, original)
                } else {
                    (original, account)
                };
                if self.registered_owner(&account)? != Some(original) {
                    return Err(DispatchError::InvalidSubAccountTransfer { from, to });
                }
                // Both length guards run before the token lookup at 0x2c004c3.
                if word(0x18)? > 100 || word(0x30)? > 100 {
                    return Err(Rejected(0x158));
                }
                let token = name(8)?;
                let amount = ctx.units(action.text(0x20)?, token, ScalerMode::Tolerant)?;
                Transfer::SubAccountSpot {
                    from,
                    to,
                    token,
                    amount,
                }
            }
            40 => {
                ctx.check_transfer_class(&original)?;
                Transfer::Usd {
                    destination: action.text(8)?.to_owned(),
                    amount: action.text(0x20)?,
                    time: word(0x58)?,
                }
            }
            51 | 59 => {
                let (account, amount, flag) = if index == 51 {
                    // 0x44c83f0 splits once. Only the amount before a
                    // delimiter is right-trimmed. Decode the address first.
                    let text = action.text(8)?;
                    if text.is_empty() {
                        return Err(Rejected(0x146));
                    }
                    let (number, sub) = match text.split_once("subaccount:") {
                        Some((number, suffix)) => (number.trim_end(), Some(parse_address(suffix)?)),
                        None => (text, None),
                    };
                    let units =
                        scale_usdc_w1(HandlerContext::decimal(number)?).map_err(Rejected)?;
                    if let Some(account) = sub {
                        // 0x2c00d20 checks the caller even for a self-reference.
                        if self.registered_owner(&account)? != Some(original) {
                            return Err(DispatchError::SubAccountNotRegistered {
                                caller: original,
                                account,
                            });
                        }
                    }
                    (sub.unwrap_or(original), units, 0x48)
                } else {
                    (original, bounded(8)?, 0x10)
                };
                ctx.check_transfer_class(&account)?;
                let to_perp = load(action.bytes, flag, 1)?;
                if self.selector.sends_disabled {
                    return Err(Rejected(0x108));
                }
                // Only decoded booleans reach modes 0 and 1 after xor 1.
                if to_perp > 1 {
                    return Err(InvalidReference(flag));
                }
                Transfer::UsdClass {
                    account,
                    amount,
                    to_perp: to_perp == 1,
                }
            }
            57 => {
                if ctx.transfer_class(&original)? == 4 && !ctx.flag_7b8 {
                    return Err(Rejected(0x18a));
                }
                // Token bounds already checked by the selector.
                Transfer::Spot {
                    token: word(8)? as usize,
                    amount: bounded(0x10)?,
                    destination: address(0x18)?,
                    time: None,
                }
            }
            71 => {
                let token = word(0x28)? as usize;
                let amount = bounded(0x30)?;
                // 0x2c33690 rechecks both nonzero option tags. On valid
                // decoded inputs the selector has already checked both indices.
                let dex = |at| {
                    if word(at)? == 0 {
                        return Ok(None);
                    }
                    let i = word(at + 8)? as usize;
                    if i >= self.state.dexes.len() {
                        return Err(Rejected(0x156));
                    }
                    Ok(Some(i))
                };
                Transfer::Asset {
                    from: dex(8)?,
                    to: dex(0x18)?,
                    token,
                    amount,
                    destination: address(0x38)?,
                    sub_account: match load(action.bytes, 0x4c, 1)? {
                        1 => Some(address(0x4d)?),
                        _ => None,
                    },
                    nonce: None,
                }
            }
            69 | 81 => {
                // Both entries construct six header references for 0x2c36330.
                // It parses the last header before the first one.
                let sub_account = match action.text(0x80)? {
                    "" => None,
                    value => Some(parse_address(value)?),
                };
                let destination = parse_address(action.text(8)?)?;
                let token = name(0x50)?;
                let amount = ctx.units(action.text(0x68)?, token, ScalerMode::Exact)?;
                let dex = |at| match action.text(at)? {
                    "spot" => Ok(None),
                    value => SelectorState::dex(self.state, value.as_bytes()).map(Some),
                };
                let from = dex(0x20)?;
                let to = dex(0x38)?;
                if index == 81 {
                    // 0x2c33240 resolves each endpoint once, using the
                    // indexed table only. Each miss retains its input.
                    let owner =
                        |user: Address| self.registered_owner(&user).map(|v| v.unwrap_or(user));
                    if owner(sub_account.unwrap_or(original))? != owner(destination)? {
                        return Err(Rejected(0x199));
                    }
                }
                Transfer::Asset {
                    from,
                    to,
                    token,
                    amount,
                    destination,
                    sub_account,
                    nonce: Some(word(if index == 69 { 0xb8 } else { 0x98 })?),
                }
            }
            _ => unreachable!("transfer handler index"),
        })
    }
}
