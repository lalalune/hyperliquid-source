//! Clocked network admission reports. The time wrapper follows the paired report
//! probe. Each timestamp is formatted independently.
use base::records::{put, Liner, Writer};
use chrono::{NaiveDateTime, Utc};
use serde::{Serialize, Serializer};
use std::{
    fmt,
    hint::black_box,
    net::{IpAddr, SocketAddr},
};

pub struct Stamp(pub NaiveDateTime);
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

/// Preserve the endpoint as received, including port and scope.
pub type Limit = (&'static str, SocketAddr);

#[inline(never)]
pub fn limit(w: &mut Writer, event: Limit) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}
#[inline(never)]
pub fn limit_at(liner: &mut Liner, now: NaiveDateTime, event: Limit) {
    put(liner, &now, &(Stamp(now), event));
}
/// The inner timestamp is the bucket start. The outer one is the write time.
pub type Excess = (Stamp, IpAddr);

#[inline(never)]
pub fn excess(w: &mut Writer, event: Excess) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}
#[inline(never)]
pub fn excess_at(liner: &mut Liner, now: NaiveDateTime, event: Excess) {
    put(liner, &now, &(Stamp(now), event));
}
#[inline(never)]
pub fn buffer(n: usize) -> Vec<u8> {
    Vec::with_capacity(n)
}

#[inline(never)]
pub fn retain() {
    #[cfg(not(ordinary))]
    black_box(serde_json::ser::discard::<std::io::Error> as *const ());
    #[cfg(not(ordinary))]
    base::records::retain_type::<std::net::Ipv4Addr>();
    black_box(buffer as *const ());

    black_box(limit as *const ());
    black_box(limit_at as *const ());
    black_box(excess as *const ());
    black_box(excess_at as *const ());
}
#[inline(always)]
fn row<T>(now: chrono::DateTime<Utc>, d: T) -> (Stamp, T) {
    (Stamp(now.naive_utc()), d)
}
