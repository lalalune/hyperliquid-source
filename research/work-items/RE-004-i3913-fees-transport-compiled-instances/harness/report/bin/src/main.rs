//! Report lines of one label and one value. Project-authored, MIT. It is compiled, never run. Keys and labels are texts of the target; type names are descriptive.
use base::records::{put, renew, Liner, Writer};
use chrono::{DateTime, Utc};
use serde::{Serialize, Serializer};
use std::{fmt, hint::black_box, ptr::drop_in_place};
mod alloc;

#[no_mangle]
#[inline(never)]
pub fn opaque(p: *const u8) { if black_box(p as usize) == 1 { panic!() } }

pub struct Stamp(DateTime<Utc>);
struct Iso<'a>(&'a &'a Stamp);
impl fmt::Display for Iso<'_> { fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { fmt::Debug::fmt(&self.0.0, f) } }
impl Serialize for Stamp { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&Iso(&self)) } }

#[inline(never)]
fn hex<'a>(text: &'a mut [u8], bytes: &[u8]) -> &'a str {
    text[..2].copy_from_slice(b"0x");
    for (at, byte) in bytes.iter().enumerate() {
        text[2 + 2 * at] = b"0123456789abcdef"[(byte >> 4) as usize];
        text[3 + 2 * at] = b"0123456789abcdef"[(byte & 15) as usize];
    }
    std::str::from_utf8(&text[..2 + 2 * bytes.len()]).unwrap()
}
pub struct Hash(pub [u8; 32]);
impl Serialize for Hash { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(hex(&mut [0u8; 66], &self.0)) } }

/// The request that a node registers: what it wants to know, by reference.
#[derive(Serialize)] pub struct Query { pub after_round: u64, pub until_block_hash: Hash }
#[derive(Serialize)] pub enum NodeIp { Ip(std::net::Ipv4Addr) }

fn row<T>(now: DateTime<Utc>, value: T) -> (Stamp, T) { (Stamp(now), value) }
/// Writes a line with the time and the value, and returns the time.
#[inline(never)]
pub fn write<T: Serialize>(w: &mut Writer, value: T) -> DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, value));
    now
}

#[inline(never)] pub fn register(w: &mut Writer, q: &Query) { write(w, ("Registering request", q)); }
#[inline(never)] pub fn verified(w: &mut Writer, ip: std::net::Ipv4Addr) { write(w, ("marking node_ip as verified", NodeIp::Ip(ip))); }
/// The type of the body that the window carried before: a total of three numbers.
#[inline(never)] pub fn total(w: &mut Writer, a: u64, b: u64, c: f64) { write(w, (a, b, c)); }

fn main() {
    black_box((register as *const (), verified as *const (), total as *const ()));
    // The node keeps the returned time, so the function has users outside its crate.
    type Write<T> = fn(&mut Writer, T) -> DateTime<Utc>;
    black_box((write as Write<(&'static str, &'static Query)>, write as Write<(&'static str, NodeIp)>, write as Write<(u64, u64, f64)>));
    black_box((drop_in_place::<std::io::Error> as *const (), drop_in_place::<Liner> as *const ()));
    black_box((renew::<String> as *const (), renew::<Query> as *const (), renew::<(u64, Hash)> as *const (), renew::<NodeIp> as *const ()));
    black_box((put::<String> as *const (), base::metrics::discard as *const (), base::records::create as *const (), base::metrics::Histogram::observe as *const ()));
    black_box([base::metrics::f0, base::metrics::f1, base::metrics::f2, base::metrics::f3, base::metrics::f4, base::records::f0, base::records::f1, base::records::f2, base::records::f3]);
}
