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
pub struct Key([u8; 32]);
impl Serialize for Key {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(base::records::hex(&mut [0u8; 66], &self.0, false))
    }
}

pub struct Peer([u8; 20]);
impl Serialize for Peer {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(base::records::hex(&mut [0u8; 42], &self.0, false))
    }
}
pub struct Query {
    after_round: Round,
    until_block_hash: Wide,
}
impl Serialize for Query {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("Query", 2)?;
        st.serialize_field("after_round", &self.after_round)?;
        st.serialize_field("until_block_hash", &self.until_block_hash)?;
        st.end()
    }
}
#[inline(never)]
pub fn request(w: &mut Writer, x: (Title, Key, Query)) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}
#[inline(never)]
pub fn timeout(w: &mut Writer, x: (&str, Peer, Query)) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}
pub fn retain() {
    black_box(keys as *const ());
    black_box(request as *const ());
    black_box(timeout as *const ());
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
        s.serialize_str(base::records::hex(text, bytes, false))
    }
}

struct Wide([u8; 32]);
impl Serialize for Wide {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 66], &self.0, s)
    }
}
pub struct H160(pub [u8; 20]);
impl Serialize for H160 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut slice = [0u8; 42];
        serialize_raw(&mut slice, &self.0, s)
    }
}
#[inline(never)]
pub fn keys(w: &mut Writer, key: H160) {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), key))
}
pub struct Round(u64);
impl Serialize for Round {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}
