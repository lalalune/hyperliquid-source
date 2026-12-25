//! Spot sender activation fee selection, node #115 VA 0x2bfc4e0.
//! The caller charges the returned plan separately. No balances are mutated here.
//! Evidence in RE-004-i3908-pair23-A-spot.

use crate::{
    MAX_ACTIVATION_FEE_USDC_NTL, Ntl, Pdi, SpotAddress, SpotCreditError, SpotTransferCreditState,
    Token, Wei, quantity_source, quote_token_unit_px, usdc_ntl_x100_to_wei,
};

/// A projection of one 0x510-byte DEX row in native iteration order.
pub struct FeeDex<'a> {
    /// Raw word at +0x378. Its type is unresolved.
    pub marker: u64,
    pub collateral: Token,
    pub pdi: Pdi,
    pub context: &'a quantity_source::Context,
}

/// The principal argument is R9 at the call site. One caller can pass zero
/// even for a nonzero transfer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeRequest {
    pub user: SpotAddress,
    pub fee_usdc: Ntl,
    pub sent_token: Token,
    pub principal: Wei,
    pub flag: bool,
}

/// Payload at output +8. The fee threshold byte is defined only for kinds 1 and 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeSource {
    Free,
    Spot {
        at_least_one_usdc: bool,
        token: Token,
        units: Wei,
    },
    Perp {
        at_least_one_usdc: bool,
        pdi: Pdi,
        debit: Ntl,
        units: Wei,
    },
}

/// Successful tag 0x1a2, including the caller's flag copied to output +0x28.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeePlan {
    pub source: FeeSource,
    pub flag: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeeError {
    /// Tag 0x105. Entries appear in the order tried.
    Unpaid {
        name: String,
        attempts: Vec<(Token, Wei)>,
    },
    /// Tag 0x154, before considering any further collateral.
    Overflow,
    /// Native panic in the price or decimal lookup.
    Metadata(SpotCreditError),
    /// Stop at the quantity model's first diagnostic or panic.
    Quantity {
        pdi: Pdi,
        stop: quantity_source::Stop,
    },
}

impl SpotTransferCreditState {
    /// Select collateral for a sender's fee. The ordered quote map and
    /// DEX contexts must describe the same immutable state.
    pub fn select_spot_fee(
        &self,
        request: FeeRequest,
        dexes: &[FeeDex<'_>],
    ) -> Result<FeePlan, FeeError> {
        let FeeRequest {
            user,
            fee_usdc,
            sent_token,
            principal,
            flag,
        } = request;
        let plan = |source| Ok(FeePlan { source, flag });
        if fee_usdc == Ntl::ZERO {
            return plan(FeeSource::Free);
        }

        let at_least_one_usdc = fee_usdc.raw() >= 1_000_000;
        let quotes = &self.quote_token_to_status;
        let candidates = if quotes.get(&sent_token.0) == Some(&0) {
            quotes.range(sent_token.0..=sent_token.0)
        } else {
            quotes.range(..)
        };
        let mut attempts = Vec::new();
        for (&index, &status) in candidates {
            if status != 0 {
                continue;
            }
            // Even the oversized-fee arm calls 0x3c49360 first. The second
            // scale at 0x4217e60 is skipped on that arm.
            let price = quote_token_unit_px(&self.tokens, index).map_err(FeeError::Metadata)?;
            if fee_usdc.raw() > MAX_ACTIVATION_FEE_USDC_NTL {
                return Err(FeeError::Overflow);
            }
            let units =
                usdc_ntl_x100_to_wei(fee_usdc.raw() * 100, index, price, false, &self.tokens)
                    .map_err(FeeError::Metadata)?
                    .ok_or(FeeError::Overflow)?;
            let token = Token(index);
            let need = if token == sent_token {
                units
                    .checked_add(principal.raw())
                    .ok_or(FeeError::Overflow)?
            } else {
                units
            };

            // A carry inside 0x3bf4fa0 fails the spot hold and permits
            // fallback. A carry adding principal above already returned 0x154.
            let row = self
                .spot_users
                .get(&user)
                .and_then(|rows| rows.get(&index))
                .copied()
                .unwrap_or_default();
            if row
                .hold
                .checked_add(need)
                .is_some_and(|sum| sum <= row.total)
            {
                return plan(FeeSource::Spot {
                    at_least_one_usdc,
                    token,
                    units: Wei(units),
                });
            }

            // 0x2bfcb25 uses fee units alone. Try each eligible DEX for
            // this token before moving on to the next quote token.
            let debit = units.div_ceil(100);
            for dex in dexes {
                if dex.marker != 1 << 63 || dex.collateral != token {
                    continue;
                }
                let available = quantity_source::quantity(dex.context, user)
                    .map_err(|stop| FeeError::Quantity { pdi: dex.pdi, stop })?;
                if available >= debit {
                    return plan(FeeSource::Perp {
                        at_least_one_usdc,
                        pdi: dex.pdi,
                        debit: Ntl(debit),
                        units: Wei(units),
                    });
                }
            }
            attempts.push((token, Wei(units)));
        }

        let name = match attempts.as_slice() {
            [(Token(0), _)] => "USDC".to_owned(),
            [(token, _)] => self.tokens[token.0 as usize].name.clone(),
            _ => "quote token (e.g., 1 USDC or USDT)".to_owned(),
        };
        Err(FeeError::Unpaid { name, attempts })
    }
}
