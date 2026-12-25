//! Records of the exchange state with derived writers. The field names are the keys that the node writes, the field types follow
//! from the offsets, the default tests and the writers that the node calls; the type names are descriptive.
#![allow(non_snake_case)]
use crate::l1_map::L1Map;
use crate::numbers::*;
use crate::types::*;
use serde::{Serialize, Serializer};

/// Block time.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Time(pub chrono::NaiveDateTime);
impl Default for Time { fn default() -> Self { Time(chrono::DateTime::UNIX_EPOCH.naive_utc()) } }

use crate::defaults::is_default;

/// Value of `user_to_evm_state`.
#[derive(Serialize, Default, PartialEq)]
pub struct UserEvmState {
    #[serde(skip_serializing_if = "is_default")] pub g: u64,
    #[serde(skip_serializing_if = "is_default")] pub t: u64,
    #[serde(skip_serializing_if = "is_default")] pub b: bool,
    #[serde(skip_serializing_if = "is_default")] pub T: Time,
}
/// A count with the time of its bucket.
#[derive(Serialize, Default, PartialEq)]
pub struct Bucketed {
    #[serde(skip_serializing_if = "is_default")] pub n: u64,
    #[serde(skip_serializing_if = "is_default")] pub t: Time,
}
#[derive(Serialize, Default, PartialEq)]
pub struct FiveCounts {
    #[serde(skip_serializing_if = "is_default")] pub t: u64,
    #[serde(skip_serializing_if = "is_default")] pub s: u64,
    #[serde(skip_serializing_if = "is_default")] pub c: u64,
    #[serde(skip_serializing_if = "is_default")] pub u: u64,
    #[serde(skip_serializing_if = "is_default")] pub l: u64,
}
#[derive(Serialize, Default, PartialEq)]
pub struct ModeCounts {
    #[serde(skip_serializing_if = "is_default")] pub p: u64,
    #[serde(skip_serializing_if = "is_default")] pub m: u64,
    #[serde(skip_serializing_if = "is_default")] pub l: u64,
    #[serde(skip_serializing_if = "is_default")] pub L: u64,
    #[serde(skip_serializing_if = "is_default")] pub M: FiveCounts,
    #[serde(skip_serializing_if = "is_default")] pub b: FiveCounts,
    #[serde(skip_serializing_if = "is_default")] pub c: FiveCounts,
    #[serde(skip_serializing_if = "is_default")] pub s: Bucketed,
    #[serde(skip_serializing_if = "is_default")] pub t: Bucketed,
}
/// Value of `ctr` in the exchange state.
#[derive(Serialize, Default, PartialEq)]
pub struct StateCounts {
    #[serde(skip_serializing_if = "is_default")] pub tn: u64,
    #[serde(skip_serializing_if = "is_default")] pub vn: u64,
    #[serde(skip_serializing_if = "is_default")] pub tc: u64,
    #[serde(skip_serializing_if = "is_default")] pub sc: u64,
    #[serde(skip_serializing_if = "is_default")] pub to: u64,
    #[serde(skip_serializing_if = "is_default")] pub so: u64,
    #[serde(skip_serializing_if = "is_default")] pub ac: ModeCounts,
    #[serde(skip_serializing_if = "is_default")] pub ad: u64,
}
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Loan(pub u64);
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub struct Signed(pub i64);
/// Row value of `pgp`, the priority gas paid by a user.
#[derive(Serialize, Default, PartialEq)]
pub struct GasPaid {
    #[serde(skip_serializing_if = "is_default")] pub w: Wei,
    #[serde(skip_serializing_if = "is_default")] pub u: Ntl,
    #[serde(skip_serializing_if = "is_default")] pub C: Signed,
    #[serde(skip_serializing_if = "is_default")] pub P: Signed,
}
#[derive(Serialize, Clone, Copy, Default, PartialEq)]
pub enum Mode { #[default] #[serde(rename = "i")] I, #[serde(rename = "u")] U, #[serde(rename = "p")] P, #[serde(rename = "d")] D }
#[derive(Serialize, Clone, Copy, PartialEq)]
pub enum Side { B, S }
/// Row value of `ust` in the exchange state.
#[derive(Serialize, Default, PartialEq)]
pub struct UserRecord {
    #[serde(skip_serializing_if = "is_default")] pub ln: Loan,
    #[serde(skip_serializing_if = "is_default")] pub R: u64,
    #[serde(skip_serializing_if = "is_default")] pub C: Signed,
    #[serde(skip_serializing_if = "is_default")] pub P: Signed,
    #[serde(skip_serializing_if = "is_default")] pub t: Time,
    #[serde(skip_serializing_if = "is_default")] pub no: u64,
    #[serde(skip_serializing_if = "is_default")] pub f: bool,
    #[serde(skip_serializing_if = "is_default")] pub r: u64,
    #[serde(skip_serializing_if = "is_default")] pub a: Mode,
    #[serde(skip_serializing_if = "is_default")] pub s: Option<Side>,
}
/// Value of `r` inside `blp`.
#[derive(Serialize)]
pub struct LendPool {
    #[serde(skip_serializing_if = "is_default")] pub u: bool,
    pub p: Ntl,
    pub t: Ring<W<23>>,
}
/// Seven plain fields without defaults.
#[derive(Serialize)]
pub struct Misc { pub apw: f64, pub ape: bool, pub tse: bool, pub mts: u64, pub nts: u64, pub uts: L1Map<Addr, u64>, pub scri: bool }
/// Leverage: cross with a factor, or isolated with a factor and raw USD. The writer of the raw USD calls `serialize_i64` itself.
#[derive(Serialize, PartialEq)]
pub enum Margin { #[serde(rename = "C")] Cross(Factor), #[serde(rename = "I")] Isolated { l: Factor, u: Delta } }
impl Default for Margin { fn default() -> Self { Margin::Cross(Factor(std::num::NonZeroU32::new(20).unwrap())) } }
#[derive(Serialize, Default, PartialEq)]
pub struct Funding {
    #[serde(skip_serializing_if = "is_default")] pub a: Signed,
    #[serde(skip_serializing_if = "is_default")] pub o: Signed,
    #[serde(skip_serializing_if = "is_default")] pub c: Signed,
}
/// A position: size, leverage, margin table, funding and entry value.
#[derive(Serialize, PartialEq)]
pub struct Held<L: Default + PartialEq> {
    #[serde(skip_serializing_if = "is_default")] pub s: Signed,
    #[serde(skip_serializing_if = "is_default")] pub l: L,
    #[serde(skip_serializing_if = "is_default")] pub M: Table,
    #[serde(skip_serializing_if = "is_default")] pub f: Funding,
    #[serde(skip_serializing_if = "is_default")] pub e: Ntl,
}
/// The one-field record of RE-010-node115-exchange-state-serializers, kept as a check of the default test.
#[derive(Serialize)]
pub struct TimeRecord { #[serde(skip_serializing_if = "is_default")] pub t: Time }
/// Integers written by hand: second users of the integer writers of the formatter in this module.
pub struct Count(pub u64);
impl Serialize for Count { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u64(self.0) } }
#[derive(Clone, Copy, PartialEq)]
pub struct Delta(pub i64);
impl Serialize for Delta { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_i64(self.0) } }
pub struct Small(pub u32);
impl Serialize for Small { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_u32(self.0) } }
/// A second record with such a map, so that its field writer has two callers.
#[derive(Serialize)]
pub struct Pages { pub m: L1Map<Addr, u64>, pub n: u64 }
