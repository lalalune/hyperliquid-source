//! Local #115 gossip diagnostics, adapted from RE-012-i3911-paired-report-writers
//! and RE-001-node115-residual-gossip-writers (MIT). The units of the number
//! and word fields are intentionally unspecified.
use base::records::{put, Liner, Writer};
use chrono::{NaiveDateTime, Utc};
use serde::{Serialize, Serializer};
use std::{fmt, hint::black_box};

pub struct Stamp(NaiveDateTime);
struct Iso<'a>(&'a &'a Stamp);

impl fmt::Display for Iso<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Debug::fmt(&self.0 .0, f)
    }
}

impl Serialize for Stamp {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&Iso(&self))
    }
}

pub struct NodeIp(pub std::net::Ipv4Addr);

impl Serialize for NodeIp {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_variant("NodeIp", 0, "Ip", &self.0)
    }
}

/// A floating measurement, including the serializer's nonfinite cases.
pub struct Number(pub f64);
impl Serialize for Number {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Number", &self.0)
    }
}

#[derive(Clone, Copy)]
pub struct Word(pub u64);
impl Serialize for Word {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Word", &self.0)
    }
}
#[repr(transparent)]
pub struct Record<T>(pub T);

impl<L: AsRef<str> + Serialize> Serialize for Record<(L, NodeIp, Word)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_copy(&self.0)
    }
}

impl<L: AsRef<str> + Serialize> Serialize for Record<(L, NodeIp, bool)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_copy(&self.0)
    }
}

impl Serialize for Record<(&'static str, NodeIp, Number)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_measurement(&self.0)
    }
}

impl Serialize for Record<(&'static str, NodeIp, bool, Number)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_flagged_measurement(&self.0)
    }
}

impl Serialize for Record<(&'static str, NodeIp, Number, String)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_measurement_error(&self.0)
    }
}

impl Serialize for Record<(&'static str, NodeIp, bool, Number, String)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.report_flagged_error(&self.0)
    }
}

// Fixed and clocked entries must retain one writer per row.
pub type Quorum = Record<(&'static str, NodeIp, Word)>;
#[inline(never)]
pub fn quorum(w: &mut Writer, event: Quorum) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn quorum_at(liner: &mut Liner, now: NaiveDateTime, event: Quorum) {
    put(liner, &now, &(Stamp(now), event));
}

pub type Reject = Record<(String, NodeIp, Word)>;
#[inline(never)]
pub fn reject(w: &mut Writer, event: Reject) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn reject_at(liner: &mut Liner, now: NaiveDateTime, event: Reject) {
    put(liner, &now, &(Stamp(now), event));
}

pub type State = Record<(&'static str, NodeIp, bool, Number)>;
#[inline(never)]
pub fn state(w: &mut Writer, event: State) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn state_at(liner: &mut Liner, now: NaiveDateTime, event: State) {
    put(liner, &now, &(Stamp(now), event));
}

pub type Kvs = Record<(&'static str, NodeIp, Number)>;
#[inline(never)]
pub fn kvs(w: &mut Writer, event: Kvs) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn kvs_at(liner: &mut Liner, now: NaiveDateTime, event: Kvs) {
    put(liner, &now, &(Stamp(now), event));
}

pub type Greeting = Record<(&'static str, NodeIp, bool)>;
#[inline(never)]
pub fn greeting(w: &mut Writer, event: Greeting) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn greeting_at(liner: &mut Liner, now: NaiveDateTime, event: Greeting) {
    put(liner, &now, &(Stamp(now), event));
}

pub type StateError = Record<(&'static str, NodeIp, bool, Number, String)>;
#[inline(never)]
pub fn state_error(w: &mut Writer, event: StateError) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn state_error_at(liner: &mut Liner, now: NaiveDateTime, event: StateError) {
    put(liner, &now, &(Stamp(now), event));
}

pub type KvsError = Record<(&'static str, NodeIp, Number, String)>;
#[inline(never)]
pub fn kvs_error(w: &mut Writer, event: KvsError) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn kvs_error_at(liner: &mut Liner, now: NaiveDateTime, event: KvsError) {
    put(liner, &now, &(Stamp(now), event));
}

#[inline(never)]
pub fn buffer(n: usize) -> Vec<u8> {
    Vec::with_capacity(n)
}

#[inline(never)]
pub fn decimal(n: u64, buf: &mut itoa::Buffer) -> &str {
    buf.format(n)
}

#[inline(never)]
pub fn retain() {
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(
        std::net::Ipv4Addr::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
    );
    #[cfg(not(ordinary))]
    black_box(serde::ser::format_u8 as *const ());
    black_box(address_text as *const ());
    black_box(quorum as *const ());
    black_box(quorum_at as *const ());
    black_box(reject as *const ());
    black_box(reject_at as *const ());
    black_box(state as *const ());
    black_box(state_at as *const ());
    black_box(kvs as *const ());
    black_box(kvs_at as *const ());
    black_box(greeting as *const ());
    black_box(greeting_at as *const ());
    black_box(state_error as *const ());
    black_box(state_error_at as *const ());
    black_box(kvs_error as *const ());
    black_box(kvs_error_at as *const ());
}

#[inline(never)]
pub fn address_text(value: std::net::Ipv4Addr) -> Vec<u8> {
    let mut writer = serde_json::Serializer::new(Vec::with_capacity(17));
    value.serialize(&mut writer).unwrap();
    writer.into_inner()
}

#[inline(always)]
fn row<T>(now: chrono::DateTime<Utc>, d: T) -> (Stamp, T) {
    (Stamp(now.naive_utc()), d)
}
