//! RE-008. The borrowed RPC timeout diagnostic and its two callers.
//! Timestamp adapter and retained roots follow RE-008-i3926-query-writers (MIT).
use base::records::{put, Liner, Writer};
use chrono::{NaiveDateTime, Utc};
use serde::{Serialize, Serializer};
use std::{fmt, hint::black_box, net::SocketAddr};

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

pub type Expiry = (&'static str, SocketAddr, String);

#[inline(never)]
pub fn expiry(w: &mut Writer, record: &Expiry) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), record));
    now
}

#[inline(never)]
pub fn expiry_at(liner: &mut Liner, now: NaiveDateTime, record: &Expiry) {
    put(liner, &now, &(Stamp(now), record));
}

// Keep a second user of the socket element, as in the incoming stream report.
#[inline(never)]
pub fn address(w: &mut Writer, record: (u64, SocketAddr)) {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), record));
}

#[inline(never)]
pub fn buffer(n: usize) -> Vec<u8> {
    Vec::with_capacity(n)
}

pub fn retain() {
    black_box(expiry as *const ());
    black_box(expiry_at as *const ());
    black_box(address as *const ());
    black_box(buffer as *const ());
}
