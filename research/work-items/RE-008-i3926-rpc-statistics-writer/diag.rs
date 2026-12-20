//! The time-stamped RPC store statistics row. The wire type and clock
//! adapter follow RE-008-node115-rpc-store-counters.
use base::records::{Liner, Writer};
use chrono::{NaiveDateTime, Utc};
use serde::{Serialize, Serializer};
use std::{fmt, hint::black_box};

use crate::rpc_updates::Report;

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

#[derive(Serialize)]
pub struct Title(&'static str);
type Pair = (&'static str, usize);
pub type Payload = (Title, (Pair, Pair));

#[inline(always)]
pub fn payload((name, [tx, block]): Report) -> Payload {
    (Title(name), (tx, block))
}

#[inline(never)]
pub fn stats(w: &mut Writer, report: Payload) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), report));
    now
}

/// Supply a deterministic clock to the same line writer in the Rust checks.
#[inline(never)]
pub fn write_at(liner: &mut Liner, now: NaiveDateTime, report: Report) {
    base::records::put(liner, &now, &(Stamp(now), payload(report)));
}

/// A separate use of buffer allocation with a run-time size. Used to
/// assemble expected byte streams in the tests.
#[inline(never)]
pub fn buffer(n: usize) -> Vec<u8> {
    Vec::with_capacity(n)
}

pub fn retain() {
    black_box(stats as *const ());
    black_box(write_at as *const ());
    black_box(buffer as *const ());
}
