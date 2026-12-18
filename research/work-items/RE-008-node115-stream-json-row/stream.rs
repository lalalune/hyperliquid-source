use base::records::Writer;
use chrono::{NaiveDateTime, Utc};
use serde::{Serialize, Serializer};
use std::{fmt, hint::black_box, net::SocketAddr};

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
pub struct Key([u8; 32]);
impl Serialize for Key {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(base::records::hex(&mut [0u8; 66], &self.0, false))
    }
}

#[inline(never)]
pub fn stream(w: &mut Writer, x: (Title, Key, SocketAddr)) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}
#[inline(never)]
pub fn note(w: &mut Writer, x: (&str, SocketAddr, String)) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}
pub fn retain() {
    black_box(stream as *const ());
    black_box(note as *const ());
}
