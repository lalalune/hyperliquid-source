// SPDX-License-Identifier: MIT
//! RE-007 oracle mark pass. Uses the MIT #115 base map and the row layouts
//! explored in RE-007-risk-oracle-clamp.
#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::collections::{btree_map, vec_deque};
use std::num::NonZeroI32;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Spot,
    Mark,
    External,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Special {
    UsdtUsdcPx,
    NativePx,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Special(Special),
    Perp(usize, Kind),
}

enum Rows<V> {
    Tree(btree_map::IntoIter<usize, V>),
    Ring(vec_deque::IntoIter<(usize, V)>),
}
impl<V> Iterator for Rows<V> {
    type Item = (usize, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Tree(t) => t.next(),
            Self::Ring(d) => d.next(),
        }
    }
}
impl<V> L1Map<usize, V> {
    fn rows(self) -> Rows<V> {
        match self {
            Self::Large(t) => Rows::Tree(t.into_iter()),
            Self::Small(d) => Rows::Ring(d.into_iter()),
        }
    }
    fn has(&self, key: &usize) -> bool {
        match self {
            Self::Large(t) => t.contains_key(key),
            Self::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
        }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time(NonZeroI32, u32, u32);
#[repr(C)]
struct Timer(f64, Option<Time>, Option<Time>);
impl Default for Timer {
    fn default() -> Self {
        Self(10., None, None)
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Price {
    px: u64,
    daily: u64,
    time: Time,
    tail: u32,
}
#[repr(C, align(8))]
struct Settings([u8; 33], Option<bool>, [u8; 6]);
#[repr(C)]
pub struct Oracle {
    rows: Vec<[Price; 3]>,
    prefix: [u64; 8],
    settings: L1Map<Key, Settings>,
    gap: [u8; 18],
    default: bool,
    opaque: [u8; 165],
    excluded: L1Map<usize, u64>,
    caps: L1Map<usize, u64>,
    timers: L1Map<Key, Timer>,
}
#[repr(C)]
pub struct Meta(Vec<[u8; 32]>, [u64; 7], usize);
type Inputs = L1Map<usize, (Option<i64>, f64)>;

#[cfg(not(test))]
unsafe extern "Rust" {
    fn elapsed(now: &Time, start: &Time) -> (i64, i32);
    #[track_caller]
    fn alert(code: u8);
}
#[inline(never)]
fn lookup<'a>(map: &'a L1Map<Key, Settings>, key: &Key) -> Option<&'a Settings> {
    map.get(key)
}
fn units(x: f64) -> u64 {
    let rounded = x.round().max(0.);
    let bounded = if !rounded.is_finite() {
        0.
    } else if rounded > u64::MAX as f64 {
        u64::MAX as f64
    } else {
        rounded
    };
    bounded as u64
}
fn asset(k: usize) -> u32 {
    if k <= 9999 {
        k as u32
    } else if k <= 99899999 {
        k as u32 + 100000
    } else {
        u32::MAX
    }
}
impl Meta {
    fn get(&self, k: usize) -> &[u8; 32] {
        let entry = if k / 10000 == self.2 {
            self.0.get(k % 10000)
        } else {
            None
        };
        entry.unwrap()
    }
    fn scale(&self, k: usize) -> f64 {
        const SCALE: [f64; 7] = [1., 10., 100., 1000., 10000., 100000., 1000000.];
        SCALE[(6 - self.get(k)[29]) as usize]
    }
}
fn seconds((mut s, mut ns): (i64, i32)) -> f64 {
    let borrow = (s < 0) & (ns > 0);
    s = s.wrapping_add(borrow as i64);
    ns = if borrow { ns - 1_000_000_000 } else { ns };
    let result = (s as f64 + ns as f64 / 1e9).max(0.);
    if result.is_finite() { result } else { 0. }
}
/// # Safety
/// The linked time subtraction and alert must obey the declared Rust ABI.
#[unsafe(no_mangle)]
pub unsafe fn clamp(
    o: &mut Oracle,
    mode: u8,
    now: &Time,
    meta: &Meta,
    inputs: Inputs,
    log: &mut Vec<String>,
) {
    let mut alarm = false;
    for (k, (value, band)) in inputs.rows() {
        let key = Key::Perp(k, Kind::Mark);
        if !o.excluded.has(&k) {
            let Some(row) = o.rows.get_mut(k % 10000) else {
                continue;
            };
            let (changed, cap) = match o.caps.get(&k) {
                Some(&max) => (max.min(row[1].px), Some(max as f64)),
                None => {
                    let mark = row[1].px;
                    let external = row[2].px as f64;
                    let lower = units(external * (1. - band.min(0.9)));
                    let upper = units(external * (1. + band));
                    (mark.max(lower).max(1).min(upper.max(1)), None)
                }
            };
            if changed != row[1].px {
                let enabled = lookup(&o.settings, &key.clone())
                    .and_then(|s| s.1)
                    .unwrap_or(o.default);
                let timer = o.timers.entry(key).or_default();
                let start = timer.1.get_or_insert(*now);
                timer.2 = Some(*now);
                let duration = seconds(unsafe { elapsed(now, start) });
                let active = duration > timer.0;
                let report = if mode == 2 {
                    active && k != 125 && k != 135
                } else {
                    active
                };
                if report {
                    if !enabled {
                        continue;
                    }
                    let urgent = value.is_none_or(|x| x > 10_000_000_000_000);
                    let id = asset(k);
                    let old = {
                        let scale = meta.scale(k);
                        row[1].px as f64 / scale
                    };
                    let new = {
                        let scale = meta.scale(k);
                        changed as f64 / scale
                    };
                    let ext = {
                        let scale = meta.scale(k);
                        row[2].px as f64 / scale
                    };
                    let max = cap.map(|v| v / meta.scale(k));
                    log.push(format!("Mark price clamped asset={id} mark_price={old} clamped_mark_price={new} external_perp_price={ext} max_mark_price={max:?}"));
                    alarm |= urgent;
                }
                if enabled {
                    if row[1].px != changed {
                        row[1].px = changed;
                        row[1].time = *now;
                    }
                }
                continue;
            }
        }
        o.timers.remove(&key);
    }
    if alarm {
        unsafe { alert(8) }
    }
}
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(test))]
fn main() {
    std::hint::black_box(clamp as *const ());
    std::hint::black_box(lookup as *const ());
    std::hint::black_box(L1Map::<Key, Timer>::remove as *const ());
    std::hint::black_box(L1Map::<Key, Timer>::entry as *const ());
    std::hint::black_box(l1_map::Entry::<Key, Timer>::or_default as *const ());
}
#[cfg(test)]
mod replay;
#[cfg(test)]
use replay::{alert, elapsed};
