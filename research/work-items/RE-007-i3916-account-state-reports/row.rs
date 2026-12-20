//! Ordered account-state reports for the Linux #115 line writer.
//! Typed probe only. Fields are supplied by the caller. Adapted from the MIT
//! tuple, socket, query and L1Map probes identified in the packet README.
use amount::decimal;
use base::records::{put, Liner, Writer};
use chrono::NaiveDateTime;
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::{
    collections::{btree_map, BTreeMap, VecDeque},
    fmt,
    hint::black_box,
};

/// Event time. The independent roll check may use a different time.
pub struct Stamp(pub NaiveDateTime);
struct Iso<'a>(&'a &'a Stamp);
impl fmt::Display for Iso<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(&self.0 .0, f)
    }
}
impl Serialize for Stamp {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Iso(&self))
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct Address(pub [u8; 20]);

/// Snapshot keys share the raw formatter with wider keys. Diff uses its inline form.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct Indexed(pub [u8; 20]);
impl Serialize for Address {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(impl_serde::serialize::to_hex_raw(
            &mut [0; 42],
            &self.0,
            false,
        ))
    }
}
#[inline(never)]
pub fn serialize_raw<S: Serializer>(
    text: &mut [u8],
    bytes: &[u8],
    s: S,
) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() {
        s.serialize_str("0x")
    } else {
        s.serialize_str(impl_serde::serialize::to_hex_raw(text, bytes, false))
    }
}
impl Serialize for Indexed {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0; 42], &self.0, s)
    }
}
pub struct Wide(pub [u8; 32]);
impl Serialize for Wide {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0; 66], &self.0, s)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Amount(pub f64);
impl Serialize for Amount {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&decimal(self.0))
    }
}
#[repr(C)]
#[derive(Clone, Debug)]
pub struct Margin {
    pub account_value: Amount,
    pub total_ntl_pos: Amount,
    pub total_raw_usd: Amount,
    pub total_margin_used: Amount,
}
#[repr(C)]
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Funding {
    pub all_time: Amount,
    pub since_open: Amount,
    pub since_change: Amount,
}
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Leverage {
    Cross {
        value: u32,
    },
    Isolated {
        value: u32,
        #[serde(rename = "rawUsd")]
        raw_usd: Amount,
    },
}
#[repr(C)]
#[derive(Clone, Debug)]
pub struct Position {
    pub entry_px: Option<Amount>,
    pub liquidation_px: Option<Amount>,
    pub coin: String,
    pub leverage: Leverage,
    pub szi: Amount,
    pub position_value: Amount,
    pub unrealized_pnl: Amount,
    pub return_on_equity: Amount,
    pub margin_used: Amount,
    pub cum_funding: Funding,
    pub max_leverage: u8,
}
impl Serialize for Position {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Position", 11)?;
        st.serialize_field("coin", &self.coin)?;
        st.serialize_field("szi", &self.szi)?;
        st.serialize_field("leverage", &self.leverage)?;
        st.serialize_field("entryPx", &self.entry_px)?;
        st.serialize_field("positionValue", &self.position_value)?;
        st.serialize_field("unrealizedPnl", &self.unrealized_pnl)?;
        st.serialize_field("returnOnEquity", &self.return_on_equity)?;
        st.serialize_field("liquidationPx", &self.liquidation_px)?;
        st.serialize_field("marginUsed", &self.margin_used)?;
        maximum(&mut st, &self.max_leverage)?;
        funding(&mut st, &self.cum_funding)?;
        st.end()
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", content = "position", rename_all = "camelCase")]
pub enum FAssetPosition {
    OneWay(Position),
}
pub type Asset = FAssetPosition;
#[derive(Clone, Debug)]
#[repr(transparent)]
pub struct Assets(pub Vec<Asset>);
struct View<'a>(&'a [Asset]);
impl Serialize for View<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut out = s.serialize_seq(Some(self.0.len()))?;
        for item in self.0 {
            out.serialize_element(item)?;
        }
        out.end()
    }
}

impl Serialize for Assets {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        View(&self.0).serialize(s)
    }
    #[cfg(prepared)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        map.serialize_value(&View(&self.0))
    }
}

/// The position vector is stored first and written fifth.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct State {
    pub asset_positions: Assets,
    pub margin_summary: Margin,
    pub cross_margin_summary: Margin,
    pub cross_maintenance_margin_used: Amount,
    pub withdrawable: Amount,
    pub time: Millis,
}
#[inline(never)]
fn positions<S: SerializeStruct>(st: &mut S, rows: &Assets) -> Result<(), S::Error> {
    st.serialize_field("assetPositions", rows)
}
impl Serialize for State {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("ClearinghouseStateApi", 6)?;
        st.serialize_field("marginSummary", &self.margin_summary)?;
        st.serialize_field("crossMarginSummary", &self.cross_margin_summary)?;
        st.serialize_field(
            "crossMaintenanceMarginUsed",
            &self.cross_maintenance_margin_used,
        )?;
        st.serialize_field("withdrawable", &self.withdrawable)?;
        positions(&mut st, &self.asset_positions)?;
        st.serialize_field("time", &self.time)?;
        st.end()
    }
}

/// Both observed storage forms emit pairs in iteration order.
/// The caller chooses the representation and supplies the ring order.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(k, v)| (k, v)),
            Self::Tree(it) => it.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(it) => it.size_hint(),
            Self::Tree(it) => it.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        match self {
            Self::Ring(r) => Iter::Ring(r.iter()),
            Self::Tree(t) => Iter::Tree(t.iter()),
        }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

/// The niche in State's vector permits Snapshot to carry a borrowed map.
pub enum Change<'a> {
    Snapshot(&'a L1Map<Indexed, State>),
    Diff(Address, State),
}

impl Serialize for Change<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Snapshot(book) => s.serialize_newtype_variant("Change", 0, "Snapshot", book),
            Self::Diff(key, state) => {
                use serde::ser::SerializeTupleVariant;
                let mut w = s.serialize_tuple_variant("Change", 1, "Diff", 2)?;
                w.serialize_field(key)?;
                w.serialize_field(state)?;
                w.end()
            }
        }
    }
}
#[repr(transparent)]
pub struct Batch<'a>(pub &'a [Change<'a>]);
impl Serialize for Batch<'_> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut out = s.serialize_seq(Some(self.0.len()))?;
        if let Some((first, tail)) = self.0.split_first() {
            out.serialize_element(first)?;
            for item in tail {
                out.serialize_element(item)?;
            }
        }
        out.end()
    }
}
pub type Row<'a> = (Stamp, Batch<'a>);
#[inline(never)]
pub fn report(w: &mut Writer, now: NaiveDateTime, row: &Row) {
    w.write(now, row)
}
#[inline(never)]
pub fn report_at(l: &mut Liner, now: &NaiveDateTime, row: &Row) {
    put(l, now, row)
}
#[inline(never)]
pub fn wide(w: &mut Writer, now: NaiveDateTime, k: &Wide) {
    w.write(now, &(Stamp(now), k))
}
#[inline(never)]
pub fn buffer(n: usize) -> Vec<u8> {
    Vec::with_capacity(n)
}
#[inline(never)]
pub fn digits(n: u64, b: &mut itoa::Buffer) -> &str {
    b.format(n)
}
// Retain the two diagnostic callers and the original number and hex widths.
pub fn retain() {
    black_box(digits as *const ());
    black_box(report as *const ());
    black_box(report_at as *const ());
    black_box(wide as *const ());
    black_box(buffer as *const ());
}

impl Serialize for Margin {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("Margin", 4)?;
        st.serialize_field("accountValue", &self.account_value)?;
        st.serialize_field("totalNtlPos", &self.total_ntl_pos)?;
        st.serialize_field("totalRawUsd", &self.total_raw_usd)?;
        st.serialize_field("totalMarginUsed", &self.total_margin_used)?;
        st.end()
    }
}

#[inline(never)]
fn maximum<S: SerializeStruct>(st: &mut S, n: &u8) -> Result<(), S::Error> {
    st.serialize_field("maxLeverage", n)
}
#[inline(never)]
fn funding<S: SerializeStruct>(st: &mut S, n: &Funding) -> Result<(), S::Error> {
    st.serialize_field("cumFunding", n)
}

#[derive(Clone, Debug)]
#[repr(transparent)]
pub struct Millis(pub u64);
impl Serialize for Millis {
    #[cfg(prepared)]
    #[inline(always)]
    fn append_value<M: serde::ser::SerializeMap + ?Sized>(
        &self,
        map: &mut M,
    ) -> Result<(), M::Error> {
        let n = self.0;
        map.serialize_value(&n)
    }
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}
