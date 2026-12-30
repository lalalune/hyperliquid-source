// SPDX-License-Identifier: MIT
// Compile-only extension of RE-012-i3927-gossip-reader-callees.
// Log ownership follows RE-012-node115-node-runtime-rejection-task.
// These records keep the address as an IPv4 value, as in
// RE-012-i3911-connection-close-reports.
pub type Log = base::records::Writer;

#[derive(serde::Serialize)]
enum RequestBody {
    ClientBlocks { start_round: u64, end_round: u64 },
    Peers,
    GossipStatus,
}

impl serde::Serialize for Record {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (self.kind, self.ip, &self.text).serialize(s)
    }
}

impl serde::Serialize for Served {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let request = match self.request {
            Request::Blocks(start_round, end_round) => RequestBody::ClientBlocks {
                start_round,
                end_round,
            },
            Request::Peers => RequestBody::Peers,
            Request::Status => RequestBody::GossipStatus,
        };
        (self.kind, self.ip, request, &self.text).serialize(s)
    }
}

// Each cache value uses the same two Arc owners
// from the caller probe. Only the first is needed for the lower bound.
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::ops::RangeInclusive;

type Map = L1Map<u64, Split>;

impl<K: Ord, V> L1Map<K, V> {
    pub fn first(&self) -> Option<(&K, &V)> {
        match self {
            Self::Small(rows) => rows.front().map(|(k, v)| (k, v)),
            Self::Large(tree) => tree.first_key_value(),
        }
    }

    pub fn last(&self) -> Option<(&K, &V)> {
        match self {
            Self::Small(rows) => rows.back().map(|(k, v)| (k, v)),
            Self::Large(tree) => tree.last_key_value(),
        }
    }
}

#[repr(C)]
pub struct Cache {
    status: Status,
    clients: Map,
    // Only the enclosing allocation size constrains these words.
    unknown: [u64; 3],
}

// The four table strides and the field offsets follow the counter
// constructor and destructor in RE-001-node115-counter-owners.
// The row types specify storage and drop behavior only.
use std::collections::HashMap;

#[repr(C)]
struct Period {
    millis: NonZeroU64,
    epoch: u64,
    exempt: fn(&IpAddr) -> bool,
}
#[repr(C)]
struct Named(u64, u64, String);
struct Watch {
    path: String,
    value: u64,
    checks: node115_base::cadence::FlushGate,
    error: Option<anyhow::Error>,
    modified: chrono::NaiveDateTime,
}

pub struct Rate {
    uses: HashMap<u64, [u64; 4]>,
    period: Period,
    extras: HashMap<u64, [u64; 3]>,
    name: Named,
    file: Option<Watch>,
    keys: HashMap<[u8; 16], u8>,
    writer: Option<Log>,
    remaining: HashMap<u64, [u64; 3]>,
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Watch>() == 80);
    assert!(size_of::<Rate>() == 512);
    assert!(offset_of!(Rate, period) == 0x158);
    assert!(offset_of!(Rate, writer) == 0x78);
    assert!(offset_of!(Rate, file) == 0x28);
    assert!(offset_of!(Rate, uses) == 0x128);
    assert!(offset_of!(Rate, extras) == 0x170);
    assert!(offset_of!(Rate, keys) == 0x1a0);
    assert!(offset_of!(Rate, remaining) == 0x1d0);
    assert!(size_of::<Cache>() == 104);
    assert!(size_of::<Status>() == 48);
    assert!(size_of::<Split>() == 16);
    assert!(size_of::<Reply>() == 48);
};

#[repr(C)]
pub struct Event(&'static str, f64, f64, bool);

pub struct Context {
    pub cache: Arc<Mutex<Cache>>,
    pub peers: Arc<RwLock<Peers>>,
    pub log: Arc<Mutex<Log>>,
    pub rate: Arc<Mutex<Rate>>,
}

impl Context {
    #[inline(never)]
    pub fn reply(&self, ip: Ipv4Addr, request: Request) -> Reply {
        match request {
            Request::Peers => Reply::Peers(snapshot(&self.peers)),
            Request::Status => Reply::Status(self.cache.lock().status),
            Request::Blocks(start, end) => Reply::Blocks(self.blocks(ip, start, end)),
        }
    }

    #[inline(always)]
    fn blocks(&self, ip: Ipv4Addr, start: u64, end: u64) -> Result<Vec<Split>, BlocksError> {
        use ClientBlocksError::*;
        if !(contains(&self.peers, ip) || ip == Ipv4Addr::LOCALHOST || ip.is_private()) {
            return Err(PeerOnlyRequest);
        }
        let span = end.checked_sub(start).ok_or(InvalidRange {
            start_round: Round(start),
            end_round: Round(end),
        })?;
        let amount = span
            .checked_add(1)
            .filter(|&n| n <= 100)
            .ok_or(RangeTooLarge)?;
        let limited = {
            let c = &mut *self.rate.lock();
            let key = IpAddr::V4(ip);
            let clock = Utc::now();
            let millis = clock.naive_utc().and_utc().timestamp_millis().max(0) as u64;
            let epoch = millis / c.period.millis;
            let advanced = epoch > c.period.epoch;
            if advanced {
                c.period.epoch = epoch;
            }
            reset(Event("reset_counters", 0.01, 0.05, advanced), c);
            charge(c, &key, amount, 10_000)
        };
        if limited {
            return Err(RateLimited);
        }
        let cache = self.cache.lock();
        let map = &cache.clients;
        let (Some((_, first)), Some((&last, _))) = (map.first(), map.last()) else {
            return Err(NoClientBlocks);
        };
        // In this header the three selected words are at +0x60,
        // +0x58 and +0xe8 relative to the first Arc allocation.
        let lower = match &first.0.header.parent {
            Parent::Qc(c) => c.rounds[2],
            Parent::Tc { tc, extra } => extra.as_ref().unwrap_or(&tc.high_qc).rounds[2],
        };
        if start <= lower {
            Err(RoundTooSmall {
                start_round: Round(start),
                first_parent_round: Round(lower),
            })
        } else if end > last {
            Err(RoundTooLarge {
                end_round: Round(end),
                max_round: Round(last),
            })
        } else {
            let Entries(work) = range(map, start..=end);
            Ok(collect(work))
        }
    }
}

// Keep a second user of each serializer so the clocked writers
// need not absorb the complete line formatting path.
#[inline(never)]
pub fn failed_at(liner: &mut base::records::Liner, now: chrono::NaiveDateTime, event: Record) {
    base::records::put(liner, &now, &(now, event));
}

#[inline(never)]
pub fn served_at(liner: &mut base::records::Liner, now: chrono::NaiveDateTime, event: Served) {
    base::records::put(liner, &now, &(now, event));
}
