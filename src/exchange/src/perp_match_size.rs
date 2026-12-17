//! Ordinary perpetual match before the fill writes, node #115 VA 0x23f5460.
//! See RE-010-node115-exchange-perp-match-entry/match-size-3919.
use crate::{perp_rest_risk::TradeLimits, Address};
use node115_assets::{Side, Sz, Szi};
use node115_fees::is_privileged_open_order_address;

/// Maker result byte at +0x2a0.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MakerStatus {
    Capacity = 0,
    ReduceOnly = 1,
    SelfTrade = 2,
    Unchanged = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MatchSize {
    pub maker: MakerStatus,
    /// Raw word at +0x278. A rejection can accompany a partial fill.
    pub taker_reason: u64,
    /// Live size at +0x298 before any fill subtraction.
    pub remaining: Sz,
    /// RCX at 0x23f5875, or zero for the no-fill return.
    pub fill: Sz,
}

/// One opposing pair after the crossing and price checks.
#[derive(Clone, Copy, Debug)]
pub struct MatchCandidate {
    pub taker: Address,
    pub taker_side: Side,
    pub remaining: Sz,
    pub maker: Address,
    pub maker_size: Sz,
    /// None for ordinary makers. A reduce-only maker without a position
    /// supplies Some(Szi(0)).
    pub reduce_position: Option<Szi>,
}

impl MatchCandidate {
    /// Query limits in fee lookup order. The caller supplies the price,
    /// asset and fee context for this pair.
    pub fn size(self, mut limits: impl FnMut(Address, Side) -> TradeLimits) -> MatchSize {
        let mut result = MatchSize {
            maker: MakerStatus::Unchanged,
            taker_reason: (1 << 63) | 27,
            remaining: self.remaining,
            fill: Sz(0),
        };
        if self.remaining.0 == 0 {
            return result;
        }
        if self.taker == self.maker
            || (is_privileged_open_order_address(&self.taker)
                && is_privileged_open_order_address(&self.maker))
        {
            result.maker = MakerStatus::SelfTrade;
            return result;
        }

        let mut lots = self.maker_size.0.min(self.remaining.0);
        if let Some(Szi(position)) = self.reduce_position {
            if position == 0 || (position < 0) != (self.taker_side == Side::Ask) {
                result.maker = MakerStatus::ReduceOnly;
                return result;
            }
            // Both setb predicates at 0x23f584d and 0x23f5853 must hold.
            if position.unsigned_abs() < lots {
                lots = position.unsigned_abs();
                result.maker = MakerStatus::ReduceOnly;
            }
        }
        if lots == 0 {
            return result;
        }

        let maker = limits(self.maker, self.taker_side.opposite());
        if maker.first < lots {
            result.maker = MakerStatus::Capacity;
            lots = maker.first;
            if lots == 0 {
                return result;
            }
        }
        let taker = limits(self.taker, self.taker_side);
        if taker.first < lots {
            // 0x23f57fe compares against the candidate after maker clipping.
            result.taker_reason = (1 << 63) | if taker.second < lots { 3 } else { 4 };
            result.remaining = Sz(taker.first);
            lots = taker.first;
        }
        result.fill = Sz(lots);
        result
    }
}
