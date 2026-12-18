use base::records::Writer;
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

#[derive(Serialize)]
pub struct Title(&'static str);
type Pair<'a> = (&'a str, usize);

#[inline(never)]
pub fn stats(w: &mut Writer, x: (Title, (Pair, Pair))) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}
pub fn retain() {
    black_box(stats as *const ());
}
