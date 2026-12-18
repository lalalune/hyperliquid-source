use base::records::hex;
use chrono::NaiveDateTime;
use serde::{Serialize, Serializer};
use std::hint::black_box;

pub struct Stamp(NaiveDateTime);
struct Iso<'a>(&'a &'a Stamp);
impl std::fmt::Display for Iso<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0 .0, f)
    }
}
impl Serialize for Stamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&Iso(&self))
    }
}

pub struct Key<const N: usize>([u8; N]);
macro_rules! key {
    ($n:literal) => {
        impl Serialize for Key<$n> {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                let mut buf = [0; 2 * $n + 2];
                s.serialize_str(hex(&mut buf, &self.0, false))
            }
        }
    };
}
key!(20);
key!(32);

#[derive(Serialize)]
pub struct RangeInner {
    key: Key<32>,
    round: u64,
}
#[repr(C)]
#[derive(Serialize)]
pub struct StatusInner {
    r: u64,
    b: bool,
}
#[derive(Serialize)]
pub struct PayloadInner {
    data: Vec<u8>,
    name: String,
}

pub struct Range(RangeInner);
impl Serialize for Range {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

pub struct Status(StatusInner);
impl Serialize for Status {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

pub struct Payload(PayloadInner);
impl Serialize for Payload {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}
use base::records::Writer;
use chrono::Utc;
macro_rules! wrap {
    ($($name:ident $ty:ty),*) => {
        $(
        #[inline(never)]
        pub fn $name(writer:&mut Writer,record:&$ty)->NaiveDateTime {
            let now=Utc::now().naive_utc();
            writer.write(now,&(Stamp(now),record));
            now
        }
        )*
        pub fn retain(){$(black_box($name as *const ());)*}
    }
}
#[derive(Serialize)]
pub struct Height {
    hardfork_version: u64,
    initial_height: u64,
    height: u64,
    scheduled_freeze_height: Option<u64>,
    consensus_time: Stamp,
    wall_clock_time: Stamp,
}

pub mod rpc {
    use super::*;
    wrap!(
        request(&str, Key<32>, Range, Option<Status>),
        failure(&str, Key<32>, Range, &Option<Status>, String)
    );
}

pub mod peer {
    use super::*;
    wrap!(
        replay(&str, &Range, Result<Status, &Payload>),
        hashtext(&str, Key<32>, String)
    );
}

pub mod text {
    use super::*;
    wrap!(
    address (&str,std::net::SocketAddr,String),
    height Height
    );
}

pub mod reply {
    use super::*;
    wrap!(outcome(&str, Key<20>, Range, Result<Status, &Payload>));
}
pub fn retain() {
    rpc::retain();
    peer::retain();
    text::retain();
    reply::retain();
}
