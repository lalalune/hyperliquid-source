#![forbid(unsafe_code)]
#![allow(non_snake_case)]
//! Rebuild of the MessagePack writer of the perp clearinghouse user record
//! {u, p, D, l, S, r} for rmp_serde Serializer<FallibleWriter> (node 115 0x4d705e0).
//! Types, keys and the skip-if-default rule follow the trading-state type library of
//! RE-002-node115-trading-state-encoders (harness/l), with two changes this FDE requires:
//! l is a NaiveDateTime written by its own Serialize (no named newtype call), and the
//! BTreeMap drops have other users so they stay out of line (see README).
use serde::Serialize as Ser;
use std::collections::BTreeMap;
use std::hint::black_box;
use std::num::{NonZeroI32, NonZeroU32};

mod l1_map;
use l1_map::L1Map;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct NtliPriv(i64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Ntli(pub NtliPriv);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct SziPriv(i64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Szi(pub SziPriv);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct NtlPriv(u64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Ntl(pub NtlPriv);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Perp(pub usize);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ScaledVlm(pub u64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RawVlm(pub u64);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date(pub NonZeroI32);
#[derive(Ser, Clone, Copy, PartialEq)]
pub struct RawLeverage(pub NonZeroU32);
#[derive(Ser, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MarginTableId(pub NonZeroU32);

#[derive(Ser, Default, PartialEq)]
pub struct CumFunding {
    #[serde(rename = "a")]
    pub all_time: Ntli,
    #[serde(rename = "o")]
    pub since_open: Ntli,
    #[serde(rename = "c")]
    pub since_change: Ntli,
}

#[derive(Ser, PartialEq)]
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
        Leverage::Cross(RawLeverage(NonZeroU32::new(20).unwrap()))
    }
}

/// One position row value; (Perp, Position) is the 72-byte row of the position map.
#[derive(Ser, PartialEq)]
pub struct Position {
    #[serde(rename = "s", skip_serializing_if = "is_default")]
    pub szi: Szi,
    #[serde(rename = "l", skip_serializing_if = "is_default")]
    pub leverage: Leverage,
    pub M: MarginTableId,
    #[serde(rename = "f", skip_serializing_if = "is_default")]
    pub cum_funding: CumFunding,
    #[serde(rename = "e", skip_serializing_if = "is_default")]
    pub entry_ntl: Ntl,
}

#[derive(Ser, Default, PartialEq)]
pub struct PositionMap {
    #[serde(rename = "p", skip_serializing_if = "is_default")]
    pub perp_to_position: L1Map<Perp, Position>,
    #[serde(rename = "n", skip_serializing_if = "is_default")]
    pub n_open_positions: usize,
}

#[derive(Ser, Default, PartialEq)]
pub struct AddCrossScaledVlm {
    #[serde(skip_serializing_if = "is_default")]
    pub a: ScaledVlm,
    #[serde(skip_serializing_if = "is_default")]
    pub c: ScaledVlm,
}

#[derive(Ser, Default, PartialEq)]
pub struct ScaledAndRawVlm {
    #[serde(skip_serializing_if = "is_default")]
    pub s: ScaledVlm,
    #[serde(skip_serializing_if = "is_default")]
    pub r: RawVlm,
}

#[derive(Ser, Default, PartialEq)]
pub struct DailyScaledVlms(pub L1Map<Date, AddCrossScaledVlm>);

/// Perp clearinghouse user record. Layout (rustc reorders): p at 0, D at 0x28, u at 0x48,
/// S at 0x50, r at 0x60, l at 0x68; size 0x78.
#[derive(Ser, PartialEq)]
#[serde(rename = "UserState")]
pub struct PerpUserState {
    #[serde(skip_serializing_if = "is_default")]
    pub u: Ntli,
    #[serde(skip_serializing_if = "is_default")]
    pub p: PositionMap,
    #[serde(skip_serializing_if = "is_default")]
    pub D: DailyScaledVlms,
    #[serde(skip_serializing_if = "is_default")]
    pub l: chrono::NaiveDateTime,
    #[serde(skip_serializing_if = "is_default")]
    pub S: ScaledAndRawVlm,
    #[serde(skip_serializing_if = "is_default")]
    pub r: ScaledVlm,
}

/// Other users of the two BTreeMap drops, as in node 115 where each has dozens of callers;
/// without them rustc inlines the tree drop into the L1Map drop glue and the default
/// value of each is_default test is dropped out of line.
fn extra_drops() {
    black_box(drop::<BTreeMap<Perp, Position>> as fn(_));
    black_box(drop::<Option<BTreeMap<Perp, Position>>> as fn(_));
    black_box(drop::<Vec<BTreeMap<Perp, Position>>> as fn(_));
    black_box(drop::<BTreeMap<Date, AddCrossScaledVlm>> as fn(_));
    black_box(drop::<Option<BTreeMap<Date, AddCrossScaledVlm>>> as fn(_));
    black_box(drop::<Vec<BTreeMap<Date, AddCrossScaledVlm>>> as fn(_));
}

fn writers<T: Ser>() {
    use rmp_serde::{encode::Error, Serializer};
    black_box((|x: &T| rmp_serde::to_vec_named(x)) as fn(&T) -> Result<Vec<u8>, Error>);
    black_box((|x: &T| {
        let mut s = Serializer::new(Vec::new()).with_struct_map();
        x.serialize(&mut s)?;
        Ok(s.into_inner())
    }) as fn(&T) -> Result<Vec<u8>, Error>);
}

fn main() {
    extra_drops();
    writers::<PositionMap>();
    writers::<ScaledAndRawVlm>();
    writers::<PerpUserState>();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<(Perp, Position)>(), 0x48);
        assert_eq!(size_of::<(Date, AddCrossScaledVlm)>(), 0x18);
        assert_eq!(offset_of!(PerpUserState, p), 0);
        assert_eq!(offset_of!(PerpUserState, D), 0x28);
        assert_eq!(offset_of!(PerpUserState, u), 0x48);
        assert_eq!(offset_of!(PerpUserState, S), 0x50);
        assert_eq!(offset_of!(PerpUserState, r), 0x60);
        assert_eq!(offset_of!(PerpUserState, l), 0x68);
        assert_eq!(size_of::<PerpUserState>(), 0x78);
    }

    #[test]
    fn default_record_writes_an_empty_map() {
        let v = PerpUserState {
            u: Ntli::default(),
            p: PositionMap::default(),
            D: DailyScaledVlms::default(),
            l: chrono::NaiveDateTime::default(),
            S: ScaledAndRawVlm::default(),
            r: ScaledVlm(7),
        };
        assert_eq!(rmp_serde::to_vec_named(&v).unwrap(), vec![0x81, 0xa1, b'r', 7]);
    }
}
