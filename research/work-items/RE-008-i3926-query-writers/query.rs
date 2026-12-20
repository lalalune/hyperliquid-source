//! RE-008. Typed model of the RPC request and peer timeout diagnostic rows.
//! Adapted from RE-008-node115-query-rows/rows.rs (MIT).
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

pub struct Key(pub [u8; 32]);
pub struct Peer(pub [u8; 20]);

impl Serialize for Key {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(impl_serde::serialize::to_hex_raw(
            &mut [0u8; 66],
            &self.0,
            false,
        ))
    }
}

impl Serialize for Peer {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(impl_serde::serialize::to_hex_raw(
            &mut [0u8; 42],
            &self.0,
            false,
        ))
    }
}

pub struct Round(pub u64);
impl Serialize for Round {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Round", &self.0)
    }
}

pub struct Wide(pub [u8; 32]);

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

impl Serialize for Wide {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 66], &self.0, s)
    }
}

pub struct Query {
    pub after_round: Round,
    pub until_block_hash: Wide,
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

#[repr(transparent)]
pub struct Body<K>(pub (&'static str, K, Query));

impl<K: Serialize> Serialize for Body<K> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.serialize_tagged(&self.0)
    }
}

#[inline(never)]
pub fn request(w: &mut Writer, x: Body<Key>) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}

#[inline(never)]
pub fn timeout(w: &mut Writer, x: Body<Peer>) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), x));
    now
}

#[inline(never)]
pub fn request_at(liner: &mut Liner, now: NaiveDateTime, x: Body<Key>) {
    put(liner, &now, &(Stamp(now), x));
}

#[inline(never)]
pub fn timeout_at(liner: &mut Liner, now: NaiveDateTime, x: Body<Peer>) {
    put(liner, &now, &(Stamp(now), x));
}

// Retain a second width for the shared formatter.
pub struct Short(pub [u8; 20]);
impl Serialize for Short {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_raw(&mut [0u8; 42], &self.0, s)
    }
}

#[inline(never)]
pub fn keys(w: &mut Writer, key: Short) {
    let now = Utc::now().naive_utc();
    w.write(now, &(Stamp(now), key))
}

#[inline(never)]
pub fn decimal(value: u64, buf: &mut itoa::Buffer) -> &str {
    buf.format(value)
}

#[inline(never)]
pub fn buffer(capacity: usize) -> Vec<u8> {
    Vec::with_capacity(capacity)
}

pub fn retain() {
    black_box(buffer as *const ());
    black_box(decimal as *const ());
    black_box(keys as *const ());
    black_box(request as *const ());
    black_box(timeout as *const ());
    black_box(request_at as *const ());
    black_box(timeout_at as *const ());
}
