use base::records::{put, Liner, Writer};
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
pub struct Title(pub &'static str);
pub struct Key(pub [u8; 32]);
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

#[inline(never)]
pub fn stream(w: &mut Writer, x: Stream) -> NaiveDateTime {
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
    black_box(buffer as *const ());
    black_box(stream as *const ());
    black_box(write_at as *const ());
    black_box(note as *const ());
}

#[repr(C)]
pub struct Stream {
    pub title: Title,
    pub key: Key,
    pub sock: SocketAddr,
}
impl Serialize for Stream {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut part = s.serialize_tuple(3)?;
        part.serialize_element(&self.title)?;
        #[cfg(ordinary)]
        part.serialize_element(&self.key)?;
        #[cfg(not(ordinary))]
        part.serialize_projected(self, |row| &row.key)?;
        part.serialize_element(&self.sock)?;
        part.end()
    }
}

#[inline(never)]
pub fn write_at(l: &mut Liner, now: NaiveDateTime, msg: Stream) {
    put(l, &now, &(Stamp(now), msg));
}

#[inline(never)]
pub fn buffer(capacity: usize) -> Vec<u8> {
    Vec::with_capacity(capacity)
}
