#![forbid(unsafe_code)]
//! Choose who pays a quote-denominated fee: a spot quote token or a clearinghouse (node 115
//! 0x54e46c0 / 0x54e50b0 / 0x2bfc4e0; behaviour observed in RE-004-i3908-spot-send-fee-paid).

use std::hint::black_box;

use crate::error::Error;
use crate::ledger::{convert, DexMode, Ledger, QuoteStatus, StateA, StateB, User};

#[derive(Clone, Copy)]
pub enum Size {
    Small,
    Large,
}

pub struct Charge {
    pub big: Size,
    pub fee: u64,
    pub extra: u64,
}

pub enum Payer {
    None,
    Spot { big: Size, token: usize, units: u64 },
    Dex { big: Size, dex: usize, ntl: u64, units: u64 },
}

pub struct FeePayer {
    pub payer: Payer,
    pub flag: bool,
}

const QUOTE: &str = "quote token (e.g., 1 USDC or USDT)";

impl Ledger {
    #[inline(always)]
    fn fee_tokens(&self, sent: usize) -> Vec<usize> {
        if self.status(sent) == Some(QuoteStatus::Active) {
            vec![sent]
        } else {
            self.quote_token_to_status
                .iter()
                .filter(|(_, status)| **status == QuoteStatus::Active)
                .map(|(token, _)| *token)
                .collect()
        }
    }

    #[inline(always)]
    fn status(&self, token: usize) -> Option<QuoteStatus> {
        self.quote_token_to_status.get(&token).copied()
    }

    fn token_name(&self, token: usize) -> &str {
        if token == 0 {
            "USDC"
        } else {
            &self.meta.token(token).name
        }
    }
}

/// Fee payer choice of 0x54e46c0 (StateA) and 0x54e50b0 (StateB). Near miss, not byte-equal.
///
/// Observed in node 115: fee == 0 -> Ok(None) with the flag; the sent token alone if its status is 0,
/// else every status-0 token of quote_token_to_status in key order (0x3d71740); for each token the
/// status error 0x10a / 0xfa / 0x176 (restricted quote token at ledger +0x00/+0x08), the fee check
/// fee <= u64::MAX / 10_000 (hoisted out of the loop), 0x3c49360 and 0x4217e60(fee * 100, ..., 0),
/// 0x154 on failure or on units + extra overflow (an eagerly built error dropped through 0x5630000),
/// 0x3bf4fa0 (hold plus need within the total) -> Spot, else a perp clearinghouse row (stride 0x510,
/// plain mode, row token) with 0x446bdd0(row, user) >= units.div_ceil(100) -> Dex, else push
/// (token, units); finally 0x105 with the single token name ("USDC" for token 0) or QUOTE.
///
/// Build devices, inferred from the diffs and not source claims:
/// - Charge is built once and passed by reference, so MIR keeps it an aggregate and LLVM computes
///   fee >= 1e6 once before the loop (node 115 keeps it as a spilled byte).
/// - fee_units is a closure capturing the ledger reference: the payload of the restricted Option is
///   then not loaded speculatively (node 115 tests the tag first).
/// - The state carries a Cell, so the map tag is reloaded after each opaque call as in node 115.
/// - L1Map::iter is inline(always) here (l1_map.rs).
macro_rules! fee_payer {
    ($name:ident, $state:ty) => {
        #[inline(never)]
        pub(crate) fn $name(
            state: &$state,
            user: &User,
            fee: u64,
            flag: bool,
            extra: u64,
            sent: usize,
        ) -> Result<FeePayer, Error> {
            if fee == 0 {
                return Ok(FeePayer { payer: Payer::None, flag });
            }
            let ledger = &state.ledger;
            let tokens = ledger.fee_tokens(sent);
            let charge = Charge { big: if fee >= 1_000_000 { Size::Large } else { Size::Small }, fee, extra };
            let fee_units = |token: usize| -> Result<u64, Error> {
                let fee = charge.fee;
                if ledger.status(token) != Some(QuoteStatus::Active) {
                    return Err(match ledger.restricted {
                        Some(t) if t == token => Error::V374,
                        Some(_) => Error::V250,
                        None => Error::V266,
                    });
                }
                let wei = ledger.meta.usdc_wei_per_base_sz(token);
                if fee > u64::MAX / 10_000 {
                    return Err(Error::V340);
                }
                let ntl = fee * 10_000;
                match convert(ntl / 100, token, wei, false, &ledger.meta) {
                    Some(units) => Ok(units),
                    None => Err(Error::V340),
                }
            };
            let mut tried = Vec::new();
            for &token in &tokens {
                let units = fee_units(token)?;
                let need = if token == sent { units.checked_add(charge.extra).ok_or(Error::V340)? } else { units };
                if ledger.can_hold(*user, token, need) {
                    return Ok(FeePayer { payer: Payer::Spot { big: charge.big, token, units }, flag });
                }
                let ntl = units.div_ceil(100);
                for dex in &state.dexes.rows {
                    if matches!(dex.mode, DexMode::Plain) && dex.token == token && dex.available(*user) >= ntl {
                        return Ok(FeePayer { payer: Payer::Dex { big: charge.big, dex: dex.index, ntl, units }, flag });
                    }
                }
                tried.push((token, units));
            }
            let name = match tokens.first() {
                Some(&first) if tokens.iter().all(|&t| t == first) => ledger.token_name(first),
                _ => QUOTE,
            };
            Err(Error::V261(name.to_string(), tried))
        }
    };
}

fee_payer!(fee_payer_54e46c0, StateA);
fee_payer!(fee_payer_54e50b0, StateB);

/// Direct caller, so that both bodies keep internal linkage.
#[inline(never)]
pub fn other_fee(a: &StateA, b: &StateB, user: &User, fee: u64, flag: bool, extra: u64, sent: usize) -> usize {
    let first = fee_payer_54e46c0(a, user, fee, flag, extra, sent);
    let second = fee_payer_54e50b0(b, user, fee, flag, extra, sent);
    usize::from(black_box(&first).is_ok()) + usize::from(black_box(&second).is_ok())
}

#[inline(never)]
pub fn anchor() {
    black_box(other_fee as fn(&StateA, &StateB, &User, u64, bool, u64, usize) -> usize);
}
