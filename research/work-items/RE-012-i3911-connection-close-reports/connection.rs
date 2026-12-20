//! Local #115 connection reports. The IP wrapper follows the paired report
//! probe. The request type follows the MIT wave-3 JSON serializer probe.
use base::records::{put, Liner, Writer};
use chrono::{NaiveDateTime, Utc};
use serde::{Serialize, Serializer};
use std::{fmt, hint::black_box, net::Ipv4Addr};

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

pub struct NodeIp(pub std::net::Ipv4Addr);

impl Serialize for NodeIp {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_variant("NodeIp", 0, "Ip", &self.0)
    }
}

#[derive(Clone, Copy)]
/// The word in the terminal record has no assumed units.
pub struct Word(pub u64);
impl Serialize for Word {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Word", &self.0)
    }
}
#[repr(transparent)]
pub struct Record<T>(pub T);
#[derive(Copy, Clone, Serialize)]
pub struct Round(pub u64);

#[derive(Serialize)]
pub enum GossipRpcRequest {
    ClientBlocks {
        start_round: Round,
        end_round: Round,
    },
    Peers,
    GossipStatus,
}

impl Serialize for Record<(&'static str, Ipv4Addr)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.address_bare(&self.0)
    }
}

impl Serialize for Record<(&'static str, NodeIp, &'static str)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.address_message(&self.0)
    }
}

impl Serialize for Record<(&'static str, NodeIp, String)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.address_message(&self.0)
    }
}

impl Serialize for Record<(&'static str, Ipv4Addr, String)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.address_message(&self.0)
    }
}

impl Serialize for Record<(&'static str, NodeIp, String, Word, Stamp)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.address_disconnect(&self.0)
    }
}

impl Serialize for Record<(&'static str, Ipv4Addr, GossipRpcRequest, String)> {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[cfg(ordinary)]
        return self.0.serialize(s);
        #[cfg(not(ordinary))]
        s.address_request(&self.0)
    }
}
// The same fixed-time entries exercise all eight call chains.
pub type Age = Record<(&'static str, NodeIp, &'static str)>;
#[inline(never)]
pub fn age(w: &mut Writer, event: Age) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn age_at(liner: &mut Liner, now: NaiveDateTime, event: Age) {
    put(liner, &now, &(Stamp(now), event));
}

pub type Failed = Record<(&'static str, NodeIp, String)>;
#[inline(never)]
pub fn failed(w: &mut Writer, event: Failed) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn failed_at(liner: &mut Liner, now: NaiveDateTime, event: Failed) {
    put(liner, &now, &(Stamp(now), event));
}

pub type CheckIp = Record<(&'static str, Ipv4Addr)>;
#[inline(never)]
pub fn check_ip(w: &mut Writer, event: CheckIp) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn check_ip_at(liner: &mut Liner, now: NaiveDateTime, event: CheckIp) {
    put(liner, &now, &(Stamp(now), event));
}

pub type ReadError = Record<(&'static str, Ipv4Addr, String)>;
#[inline(never)]
pub fn read_error(w: &mut Writer, event: ReadError) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn read_error_at(liner: &mut Liner, now: NaiveDateTime, event: ReadError) {
    put(liner, &now, &(Stamp(now), event));
}

pub type Disconnect = Record<(&'static str, NodeIp, String, Word, Stamp)>;
#[inline(never)]
pub fn disconnect(w: &mut Writer, event: Disconnect) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn disconnect_at(liner: &mut Liner, now: NaiveDateTime, event: Disconnect) {
    put(liner, &now, &(Stamp(now), event));
}

pub type RequestError = Record<(&'static str, Ipv4Addr, GossipRpcRequest, String)>;
#[inline(never)]
pub fn request_error(w: &mut Writer, event: RequestError) -> chrono::DateTime<Utc> {
    let now = Utc::now();
    w.write(now.naive_utc(), &row(now, event));
    now
}

#[inline(never)]
pub fn request_error_at(liner: &mut Liner, now: NaiveDateTime, event: RequestError) {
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
    #[cfg(not(ordinary))]
    base::records::retain_type::<Ipv4Addr>();
    black_box(buffer as *const ());
    #[cfg(not(ordinary))]
    black_box(escape as *const ());
    black_box(decimal as *const ());
    black_box(
        std::net::Ipv4Addr::serialize::<&mut serde_json::Serializer<&mut Vec<u8>>> as *const (),
    );
    #[cfg(not(ordinary))]
    black_box(serde::ser::format_u8 as *const ());
    black_box(address_text as *const ());
    black_box(age as *const ());
    black_box(age_at as *const ());
    black_box(failed as *const ());
    black_box(failed_at as *const ());
    black_box(check_ip as *const ());
    black_box(check_ip_at as *const ());
    black_box(read_error as *const ());
    black_box(read_error_at as *const ());
    black_box(disconnect as *const ());
    black_box(disconnect_at as *const ());
    black_box(request_error as *const ());
    black_box(request_error_at as *const ());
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

// Keep a second user of string escaping in this compilation unit.
#[cfg(not(ordinary))]
#[inline(never)]
pub fn escape(mut output: &mut Vec<u8>, text: &str) -> std::io::Result<()> {
    serde_json::ser::format_escaped_str_contents(
        &mut output,
        &mut serde_json::ser::CompactFormatter,
        text,
    )
}
