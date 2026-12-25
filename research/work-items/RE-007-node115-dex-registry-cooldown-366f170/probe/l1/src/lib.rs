//! l1 crate: clean-room rebuild of node #115 FDE 0x366f170 (704 B): per-user 2.5-second cooldown check of
//! l1/dex_registry, reached through GOT 0x64e79b0 from 0x2bf1fd7, 0x54cdb0f and 0x54ce71f (MIT).
//! Offsets, constants and call shapes are read from the target disassembly; names are invented.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use chrono::{NaiveDateTime, TimeDelta};

#[cfg(not(local_map))]
use support::L1Map;

/// Negative control: the same map defined in the calling crate.
#[cfg(local_map)]
pub enum L1Map<K, V> {
    Small(std::collections::VecDeque<(K, V)>),
    Large(std::collections::BTreeMap<K, V>),
}
#[cfg(local_map)]
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(deque) => deque
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|idx| deque.get(idx).map(|(_, v)| v)),
            Self::Large(map) => map.get(key),
        }
    }
}

#[cfg(not(local_helper))]
use support::saturating_add;

/// Negative control: the saturating add defined in the calling crate.
#[cfg(local_helper)]
fn saturating_add(time: &NaiveDateTime, delta: TimeDelta) -> NaiveDateTime {
    time.checked_add_signed(delta).unwrap_or(NaiveDateTime::MAX)
}

/// u16-tagged error (0x70 B in the dex-registry packets). Only the tag is written here:
/// 0x7c = still cooling down, Ok(()) = niche 0x1a2. Other variants give the type its shape.
#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Small(u16, u32) = 1,
    S1(String) = 2,
    S2(String, String) = 3,
    B1(Box<dyn core::any::Any>) = 0x3d,
    V1(Vec<String>) = 0x40,
    Cooldown = 0x7c,
    TooSoon = 0x7d,
    S3(String) = 0x100,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

/// Owner of the map: 32 opaque bytes, then L1Map<user, last time> at +0x20
/// (VecDeque cap +0x20 with niche i64::MIN for Large, ptr/root +0x28, head/height +0x30, len +0x38).
#[repr(C)]
pub struct Cooldowns {
    _p: [u64; 4],
    pub last: L1Map<[u8; 20], NaiveDateTime>,
}

/// Cooldown in seconds (binary64 2.5 at #115 0x459530).
const COOLDOWN_SECS: f64 = 2.5;

#[inline(never)]
pub fn dexreg_cooldown(c: &Cooldowns, now: &NaiveDateTime, user: &[u8; 20]) -> Result<(), L1Error> {
    match c.last.get(user).copied() {
        None => Ok(()),
        Some(last) => {
            let d = support::duration_from_seconds(COOLDOWN_SECS);
            let td = TimeDelta::nanoseconds(i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
            if saturating_add(&last, td) > *now {
                Err(L1Error::Cooldown)
            } else {
                Ok(())
            }
        }
    }
}

