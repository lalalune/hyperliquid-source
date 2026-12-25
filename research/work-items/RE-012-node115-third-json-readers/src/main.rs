//! JSON readers of the third reader crate of #115. The program is never run.
#![allow(dead_code)]
use serde::{de::{Error as _, Expected, IgnoredAny, Unexpected}, Deserialize};
use serde_json::{de::{Deserializer, StrRead}, Error};
use std::{collections::BTreeSet, hint::black_box, io, net::Ipv4Addr, ptr::drop_in_place};

#[derive(Deserialize)]
pub enum Chain { Local, Sandbox, Testnet, Mainnet }

#[derive(Deserialize)]
pub enum RootNodeIp { Ip(Ipv4Addr) }

#[derive(Deserialize)]
pub struct GossipConfigInner {
    pub root_node_ips: Vec<RootNodeIp>,
    pub try_new_peers: bool,
    pub chain: Chain,
    #[serde(default)]
    pub reserved_peer_ips: BTreeSet<Ipv4Addr>,
    #[serde(default)]
    pub n_gossip_peers: Option<usize>,
    #[serde(default)]
    pub split_client_blocks: bool,
}

#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    }
    struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { _rjem_malloc(l.size()) }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), 0) }
    }
    #[global_allocator]
    static ALLOCATOR: Jemalloc = Jemalloc;
}

/// Seconds: zero or a positive finite number.
pub struct Duration(pub f64);
impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = f64::deserialize(d)?;
        if v.is_finite() && v >= 0.0 { Ok(Self(v)) } else { Err(D::Error::custom("invalid Duration")) }
    }
}

#[derive(Deserialize)]
#[serde(default)]
pub struct HeartbeatJailingConfig {
    pub dry_run: bool,
    pub latency_ema_jail_threshold: Duration,
}
impl Default for HeartbeatJailingConfig {
    fn default() -> Self { Self { dry_run: true, latency_ema_jail_threshold: Duration(0.15) } }
}

/// The signers of a multi-signature account. How an address is read is not compared.
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address([u8; 20]);
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigSigners { pub authorized_users: BTreeSet<Address>, pub threshold: usize }

/// A second struct reader. The node has several in this crate, which keep
/// `has_next_key` a function of its own.
#[derive(Deserialize)]
pub struct AlertConfig { pub bucket_limit_mult_threshold: usize }

/// Other users of functions that the node also calls from other places: a
/// single caller would absorb them, or fix one of their arguments.
#[no_mangle]
#[inline(never)]
pub fn keep_drop() { black_box(drop_in_place::<io::Error> as unsafe fn(_)); }

#[no_mangle]
#[inline(never)]
pub fn keep_ignore(d: &mut Deserializer<StrRead<'static>>) -> Result<IgnoredAny, Error> { Deserialize::deserialize(d) }

struct Wide(u64);
struct Narrow(u8);
impl Expected for Wide {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}", self.0) }
}
impl Expected for Narrow {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "q{}", self.0) }
}
#[no_mangle]
#[inline(never)]
pub fn keep_errors(n: usize, m: usize, a: u64, b: u8) -> [Error; 4] {
    [Error::invalid_length(n, &Wide(a)), Error::invalid_length(m, &Narrow(b)),
     Error::invalid_type(Unexpected::Unsigned(a), &Wide(a)),
     Error::invalid_type(Unexpected::Unsigned(n as u64), &Narrow(b))]
}

/// Another user of the iterator, which the node has too.
#[cfg(feature = "small")]
#[no_mangle]
#[inline(never)]
pub fn keep_addresses(v: BTreeSet<Address>) -> Vec<Address> { v.into_iter().collect() }

/// Two calls for each type, so that `from_trait` stays out of line.
macro_rules! read {
    ($($t:ty),*) => {$(
        drop(black_box(serde_json::from_str::<$t>(black_box("{}"))));
        drop(black_box(serde_json::from_str::<$t>(black_box("[]"))));
    )*};
}

fn main() {
    black_box([keep_drop as *const (), keep_ignore as *const (), keep_errors as *const ()]);
    black_box(serde_json::from_str::<AlertConfig> as fn(&'static str) -> _);
    #[cfg(not(feature = "small"))]
    read!(GossipConfigInner);
    #[cfg(feature = "small")]
    {
        black_box(keep_addresses as fn(_) -> _);
        read!(HeartbeatJailingConfig, Option<MultiSigSigners>);
    }
}
