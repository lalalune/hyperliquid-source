//! User leg minimum, node #115 0x36939f0..0x3693bc1.
//! The two leading words in the pairs are carried by the user reply. This
//! guard only consumes their adjacent share counts.

use crate::bole_reserve::{
    shares_to_wei_ceil, shares_to_wei_floor, ReserveRecord, BOLE_MIN_LEG_NTL,
};
use crate::token_scaling::{scale_div_rounded, token_scale, ScalingError, TokenDecimals};
use node115_base::l1_map::L1Map;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Leg {
    pub carried: u64,
    pub shares: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Position {
    pub borrow: Leg,
    pub supply: Leg,
}

/// Sorted 40-byte token/position rows in a deque, or a tree keyed by token.
pub type UserPositions = L1Map<u64, Position>;

/// Only AL is significant on a normal return from the guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LegStatus {
    BelowMinimum = 7,
    ConversionFailed = 12,
    Accepted = 13,
}

/// Conditions outside the normal return path of the binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegFault {
    Metadata(ScalingError),
    ZeroOraclePrice,
}

/// Reconstruct the selected leg test, including the lookup and the call to
/// 0x4217e60. The minimum is rounded up even when testing supply shares.
/// Metadata faults and a zero divisor are exposed without panicking.
pub fn check_min_notional(
    positions: &UserPositions,
    token: u64,
    borrow: bool,
    reserve: &ReserveRecord,
    tokens: &[TokenDecimals],
) -> Result<LegStatus, LegFault> {
    let Some(position) = positions.get(&token) else {
        return Ok(LegStatus::Accepted);
    };
    let amount = if borrow {
        shares_to_wei_ceil(position.borrow.shares, reserve.word(0x58))
    } else {
        shares_to_wei_floor(position.supply.shares, reserve.word(0x78))
    };
    let amount = match amount {
        Ok(0) => return Ok(LegStatus::Accepted),
        Ok(wei) => wei,
        Err(_) => return Ok(LegStatus::ConversionFailed),
    };

    // Token zero goes through the same metadata lookup as every other token.
    let scale = token_scale(tokens, token as usize).map_err(LegFault::Metadata)?;
    let price = std::num::NonZeroU64::new(reserve.word(0x10)).ok_or(LegFault::ZeroOraclePrice)?;
    Ok(
        match scale_div_rounded(BOLE_MIN_LEG_NTL, scale, price, true) {
            None => LegStatus::ConversionFailed,
            Some(bound) if amount < bound => LegStatus::BelowMinimum,
            Some(_) => LegStatus::Accepted,
        },
    )
}
