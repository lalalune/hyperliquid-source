// SPDX-License-Identifier: MIT
//! Independent #115 layout probe at the boundary between decode and encode.
//! The six helpers below and the clock are call boundaries, not implementations.
use crate::gossip_rpc::{Client, Parent};
use base::l1_map::L1Map;
use parking_lot::{Mutex, RwLock};
use std::{
    net::{IpAddr, Ipv4Addr},
    num::{NonZeroI32, NonZeroU64},
    ops::RangeInclusive,
    sync::Arc,
};

#[derive(Clone, Copy)]
pub enum Request {
    Blocks(u64, u64),
    Peers,
    Status,
}
#[derive(Clone, Copy)]
pub enum Status {
    Ready([u64; 5]),
    Waiting,
    Closed,
}
pub type Peers = L1Map<u64, u64>;
pub enum Reply {
    Blocks(Result<Vec<Client>, Error>),
    Peers(Peers),
    Status(Status),
}
pub enum Error {
    Denied,
    Reversed(u64, u64),
    Span,
    Limited,
    Empty,
    Low(u64, u64),
    High(u64, u64),
}
type Map = L1Map<u64, Client>;
#[repr(C)]
pub struct Cache {
    status: Status,
    clients: Map,
}
#[repr(C)]
pub struct Context {
    cache: Arc<Mutex<Cache>>,
    peers: Arc<RwLock<Peers>>,
    log: Arc<Mutex<()>>,
    count: Arc<Mutex<Counter>>,
}
#[repr(C)]
pub struct Counter {
    data: [u64; 43],
    period: NonZeroU64,
    epoch: u64,
}
#[repr(C)]
pub struct Event(&'static str, f64, f64, bool);
#[repr(C)]
pub struct Time(NonZeroI32, u32, u32);
impl Time {
    // Packed year and ordinal. Shift nonpositive years by complete Gregorian cycles.
    fn millis(self) -> u64 {
        let y = self.0.get() >> 13;
        let mut prev = y - 1;
        let mut days: i32 = 0;
        if y <= 0 {
            let cycles = 1 - prev / 400;
            prev += 400 * cycles;
            days -= 146097 * cycles;
        }
        let ordinal = (self.0.get() >> 4) & 511;
        let c = prev / 100;
        let date = days + ordinal + ((prev * 1461) >> 2) - c + (c >> 2) - 719163;
        ((date as i64 * 86400 + self.1 as i64) * 1000 + (self.2 / 1000000) as i64).max(0) as u64
    }
}
unsafe extern "Rust" {
    fn now() -> Time;
}
macro_rules! delegate {
    ($name:ident, $ext:ident, ($($arg:ident: $ty:ty),*) -> $ret:ty) => {
        #[inline(never)]
        fn $name($($arg: $ty),*) -> $ret {
            unsafe extern "Rust" {
                fn $ext($($arg: $ty),*) -> $ret;
            }
            unsafe { $ext($($arg),*) }
        }
    };
}

delegate!(snapshot, snapshot_ext, (peers: &Arc<RwLock<Peers>>) -> Peers);
delegate!(contains, contains_ext, (peers: &Arc<RwLock<Peers>>, ip: Ipv4Addr) -> bool);
delegate!(reset, reset_ext, (event: Event, counter: &mut Counter) -> ());
delegate!(charge, charge_ext, (counter: &mut Counter, ip: &IpAddr, amount: u64, budget: u64) -> bool);
#[repr(C)]
pub struct Entries([u64; 7]);
delegate!(range, range_ext, (map: &Map, bounds: RangeInclusive<u64>) -> Entries);
delegate!(collect, collect_ext, (it: [u64; 7]) -> Vec<Client>);

// Retain a shared charge signature across callers with different limits.
pub fn listener_charge(c: &mut Counter, key: &IpAddr, a: u64, b: u64) -> bool {
    charge(c, key, a, b)
}
impl Context {
    pub fn reply(&self, ip: Ipv4Addr, request: Request) -> Reply {
        match request {
            Request::Peers => Reply::Peers(snapshot(&self.peers)),
            Request::Status => Reply::Status(self.cache.lock().status),
            Request::Blocks(start, end) => Reply::Blocks(self.blocks(ip, start, end)),
        }
    }
    #[inline(always)]
    fn blocks(&self, ip: Ipv4Addr, start: u64, end: u64) -> Result<Vec<Client>, Error> {
        use Error::*;
        if !(contains(&self.peers, ip) || ip == Ipv4Addr::LOCALHOST || ip.is_private()) {
            return Err(Denied);
        }
        let span = end.checked_sub(start).ok_or(Reversed(start, end))?;
        if span > 99 {
            return Err(Span);
        }
        let limited = {
            let mut c = self.count.lock();
            let key = IpAddr::V4(ip);
            let epoch = unsafe { now() }.millis() / c.period;
            let advanced = epoch > c.epoch;
            if advanced {
                c.epoch = epoch;
            }
            reset(Event("reset_counters", 0.01, 0.05, advanced), &mut c);
            charge(&mut c, &key, span + 1, 10000)
        };
        if limited {
            return Err(Limited);
        }
        let cache = self.cache.lock();
        let map = &cache.clients;
        let (Some((_, first)), Some((&last, _))) = (map.first(), map.last()) else {
            return Err(Empty);
        };
        let lower = match &first.block.parent {
            Parent::Certificate(c) => c.info.round,
            Parent::Timeout(t) => t.other.as_ref().unwrap_or(&t.certificate).info.round,
        };
        if start <= lower {
            Err(Low(start, lower))
        } else if end > last {
            Err(High(end, last))
        } else {
            let values = range(map, start..=end);
            Ok(collect(values.0))
        }
    }
}
