#![forbid(unsafe_code)]
#![allow(non_snake_case)]
//! Clean-room Rust reconstruction of Node #115 `risk` `Position` MessagePack
//! serializers (`0x448a480`, `0x448aa30`) and `Position::merge` (`0x448b9d0`).

use serde::Serialize;
use std::num::{NonZeroU32, NonZeroU64};
use std::ops::{Add, AddAssign};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Ntli(pub i64);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Szi(pub i64);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Ntl(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RawLeverage(pub NonZeroU32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct MarginTableId(pub NonZeroU32);

impl Default for MarginTableId {
    fn default() -> Self {
        Self(NonZeroU32::new(20).unwrap())
    }
}

pub fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

#[derive(Debug, Clone, Copy, Default, Eq, Serialize)]
pub struct CumFunding {
    #[serde(rename = "a", skip_serializing_if = "is_default")]
    pub all_time: Ntli,
    #[serde(rename = "o", skip_serializing_if = "is_default")]
    pub since_open: Ntli,
    #[serde(rename = "c", skip_serializing_if = "is_default")]
    pub since_change: Ntli,
}

impl PartialEq for CumFunding {
    fn eq(&self, other: &Self) -> bool {
        (self.all_time == other.all_time && self.since_open == other.since_open)
            && self.since_change == other.since_change
    }
}

impl CumFunding {
    #[inline]
    pub fn merge(&mut self, other: &Self) {
        self.all_time += other.all_time;
        self.since_open += other.since_open;
        self.since_change += other.since_change;
    }
}

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Leverage {
    #[serde(rename = "C")]
    Cross(RawLeverage),
    #[serde(rename = "I")]
    Isolated {
        #[serde(rename = "l")]
        leverage: RawLeverage,
        #[serde(rename = "u")]
        raw_usd: Ntli,
    },
}

impl Default for Leverage {
    fn default() -> Self {
        Self::Cross(RawLeverage(NonZeroU32::new(20).unwrap()))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Position {
    #[serde(rename = "s", skip_serializing_if = "is_default")]
    pub szi: Szi,
    #[serde(rename = "l", skip_serializing_if = "is_default")]
    pub leverage: Leverage,
    #[serde(rename = "M", skip_serializing_if = "is_default")]
    pub margin_table_id: MarginTableId,
    #[serde(rename = "f", skip_serializing_if = "is_default")]
    pub cum_funding: CumFunding,
    #[serde(rename = "e", skip_serializing_if = "is_default")]
    pub entry_ntl: Ntl,
}

impl Add for Ntl {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        match self.0.checked_add(rhs.0) {
            Some(v) => Self(v),
            None => {
                risk_overflow_ext::report_overflow(0);
                Self(self.0.saturating_add(rhs.0))
            }
        }
    }
}

impl Add for Szi {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        match self.0.checked_add(rhs.0) {
            Some(v) => Self(v),
            None => {
                risk_overflow_ext::report_overflow(0);
                Self(self.0.saturating_add(rhs.0))
            }
        }
    }
}

impl AddAssign for Ntli {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        match self.0.checked_add(rhs.0) {
            Some(v) => self.0 = v,
            None => {
                risk_overflow_ext::report_overflow(0);
                self.0 = self.0.saturating_add(rhs.0);
            }
        }
    }
}

#[inline]
fn sat_add_sz(a: u64, b: u64) -> u64 {
    match a.checked_add(b) {
        Some(v) => v,
        None => {
            risk_overflow_ext::report_overflow(0);
            a.saturating_add(b)
        }
    }
}

#[inline]
fn div_px(ntl: u64, sz: u64) -> Option<NonZeroU64> {
    if sz == 0 {
        return None;
    }
    if ntl < sz {
        return None;
    }
    NonZeroU64::new(ntl / sz)
}

#[inline(never)]
pub fn position_merge(dst: &mut Position, _ctx: u64, other: &Position) {
    if dst.szi.0 == 0 {
        dst.leverage = other.leverage;
    }
    let total_ntl = dst.entry_ntl + other.entry_ntl;
    let abs_sum = sat_add_sz(dst.szi.0.unsigned_abs(), other.szi.0.unsigned_abs());
    let new_szi = dst.szi + other.szi;
    dst.szi = new_szi;
    dst.entry_ntl = Ntl(div_px(total_ntl.0, abs_sum).map_or(0, |px| {
        px.get()
            .checked_mul(new_szi.0.unsigned_abs())
            .filter(|&v| v < i64::MAX as u64)
            .unwrap_or(0)
    }));
    dst.cum_funding.merge(&other.cum_funding);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_position_omits_all_fields_in_rmp() {
        let p = Position::default();
        assert_eq!(rmp_serde::to_vec_named(&p).unwrap(), vec![0x80]);
        assert_eq!(rmp_serde::to_vec(&p).unwrap(), vec![0x90]);
    }

    #[test]
    fn non_default_position_roundtrips_expected_keys() {
        let p = Position {
            szi: Szi(-500),
            leverage: Leverage::Isolated {
                leverage: RawLeverage(NonZeroU32::new(5).unwrap()),
                raw_usd: Ntli(12_345),
            },
            margin_table_id: MarginTableId(NonZeroU32::new(7).unwrap()),
            cum_funding: CumFunding {
                all_time: Ntli(-10),
                since_open: Ntli(0),
                since_change: Ntli(3),
            },
            entry_ntl: Ntl(99_000),
        };
        let bytes = rmp_serde::to_vec_named(&p).unwrap();
        // 5-entry fixmap (0x85)
        assert_eq!(bytes[0], 0x85);
        assert!(bytes.windows(2).any(|w| w == [0xa1, b's']));
        assert!(bytes.windows(2).any(|w| w == [0xa1, b'M']));
        assert!(bytes.windows(2).any(|w| w == [0xa1, b'f']));
        assert!(bytes.windows(2).any(|w| w == [0xa1, b'e']));
    }

    #[test]
    fn merge_updates_leverage_weighted_entry_and_funding() {
        let mut a = Position::default();
        let b = Position {
            szi: Szi(10),
            leverage: Leverage::Cross(RawLeverage(NonZeroU32::new(3).unwrap())),
            margin_table_id: MarginTableId::default(),
            cum_funding: CumFunding { all_time: Ntli(5), since_open: Ntli(-2), since_change: Ntli(1) },
            entry_ntl: Ntl(1_000),
        };
        position_merge(&mut a, 0, &b);
        assert_eq!(a.leverage, b.leverage);
        assert_eq!(a.szi, Szi(10));
        assert_eq!(a.entry_ntl, Ntl(1_000));
        assert_eq!(a.cum_funding, b.cum_funding);

        let c = Position {
            szi: Szi(-4),
            leverage: Leverage::default(),
            margin_table_id: MarginTableId::default(),
            cum_funding: CumFunding { all_time: Ntli(7), since_open: Ntli(2), since_change: Ntli(-1) },
            entry_ntl: Ntl(400),
        };
        position_merge(&mut a, 0, &c);
        // szi was non-zero, so leverage stays Cross(3)
        assert_eq!(a.leverage, b.leverage);
        assert_eq!(a.szi, Szi(6));
        // avg px = 1400 / 14 = 100 -> entry_ntl = 100 * 6 = 600
        assert_eq!(a.entry_ntl, Ntl(600));
        assert_eq!(a.cum_funding, CumFunding { all_time: Ntli(12), since_open: Ntli(0), since_change: Ntli(0) });
    }

    #[test]
    fn merge_saturates_on_overflow_without_panicking() {
        let mut a = Position {
            szi: Szi(i64::MAX),
            entry_ntl: Ntl(u64::MAX),
            cum_funding: CumFunding { all_time: Ntli(i64::MAX), since_open: Ntli(i64::MIN), since_change: Ntli(0) },
            ..Position::default()
        };
        let b = Position {
            szi: Szi(10),
            entry_ntl: Ntl(10),
            cum_funding: CumFunding { all_time: Ntli(1), since_open: Ntli(-1), since_change: Ntli(5) },
            ..Position::default()
        };
        position_merge(&mut a, 0, &b);
        assert_eq!(a.szi, Szi(i64::MAX));
        assert_eq!(a.cum_funding.all_time, Ntli(i64::MAX));
        assert_eq!(a.cum_funding.since_open, Ntli(i64::MIN));
        assert_eq!(a.cum_funding.since_change, Ntli(5));
    }
}
