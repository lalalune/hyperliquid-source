//! Clean-room model of the exchange misc state written by #115 Compound::serialize_field (0x2ce9840, 0x5675850).
//! Field names and types: the ExchangeMisc visitors (RE-005-i3912-l1map-rmp-visitors-2 misc.rs); offsets: the #115 writer.
//! OracleUpdates, User, CValidator and UtaKind are stand-ins of the right size; the writer calls their serializers out of line.
//! Build devices (not claims about the node): Other gives serialize_field::<ExchangeMisc> a second caller with the same key,
//! and its bool/usize/NaiveDateTime fields give those field helpers more callers, so they keep the key as an argument;
//! Opts gives rmp serialize_none several users, so it stays out of line.
pub use base::{BucketGuard, L1Map};
pub use chrono::NaiveDateTime;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CValidator(pub [u8; 20]);

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum UtaKind { Technical, Treasury }

#[derive(Serialize)]
pub struct OracleUpdates {
    pub a: BTreeMap<String, u64>,
    pub b: Vec<u64>,
    pub c: Vec<u64>,
    pub d: u64,
}

#[derive(Serialize)]
pub struct PublisherVisorVersionReport {
    pub version: Option<[u8; 20]>,
    pub time: NaiveDateTime,
}

#[derive(Serialize)]
pub struct ExchangeMisc {
    pub uta: L1Map<User, (usize, UtaKind)>,
    pub mou: OracleUpdates,
    pub sgd: Option<f64>,
    pub sog: BucketGuard,
    pub tde: bool,
    pub tce: bool,
    pub i: Option<(u64, bool)>,
    pub mtpt: usize,
    pub pmc: NaiveDateTime,
    pub sre: BTreeSet<User>,
    pub vpv: L1Map<CValidator, PublisherVisorVersionReport>,
    pub aci: NonZeroU64,
}

#[derive(Serialize)]
pub struct Exchange {
    pub n: u64,
    pub msc: ExchangeMisc,
    pub t: NaiveDateTime,
    pub k: usize,
    pub f: bool,
    pub s: BTreeSet<User>,
}

#[derive(Serialize)]
pub struct Other {
    pub msc: ExchangeMisc,
    pub f1: bool,
    pub k1: usize,
    pub t1: NaiveDateTime,
    pub f2: bool,
    pub k2: usize,
    pub t2: NaiveDateTime,
    pub f3: bool,
    pub k3: usize,
    pub t3: NaiveDateTime,
    pub g: BucketGuard,
    pub t: NaiveDateTime,
    pub k: usize,
    pub f: bool,
    pub s: BTreeSet<User>,
}

pub fn offsets() -> [usize; 12] {
    use std::mem::offset_of as o;
    [o!(ExchangeMisc, uta), o!(ExchangeMisc, mou), o!(ExchangeMisc, sgd), o!(ExchangeMisc, sog), o!(ExchangeMisc, tde), o!(ExchangeMisc, tce),
     o!(ExchangeMisc, i), o!(ExchangeMisc, mtpt), o!(ExchangeMisc, pmc), o!(ExchangeMisc, sre), o!(ExchangeMisc, vpv), o!(ExchangeMisc, aci)]
}

pub mod named {
    #[inline(never)]
    pub fn w<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec_named(v)
    }
}

pub mod compact {
    #[inline(never)]
    pub fn w<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        rmp_serde::to_vec(v)
    }
}

#[derive(Serialize)]
pub struct Opts {
    pub a: Option<u64>,
    pub b: Option<u32>,
    pub c: Option<u16>,
    pub d: Option<bool>,
    pub e: Option<i64>,
    pub f: Option<u8>,
}
