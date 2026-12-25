use chrono::NaiveDateTime;
use support::{alert, units, L1Map};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Spot,
    Mark,
    External,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Special(bool),
    Perp(usize, Kind),
}
#[repr(C)]
pub struct Price {
    px: u64,
    other: u64,
    time: NaiveDateTime,
    tail: u32,
}
#[repr(C)]
pub struct Settings {
    head: [u64; 4],
    a: u8,
    on: Option<bool>,
    tail: [u8; 6],
}
#[repr(C)]
pub struct Timer {
    limit: f64,
    first: Option<NaiveDateTime>,
    last: Option<NaiveDateTime>,
}
impl Default for Timer {
    fn default() -> Self {
        Timer {
            limit: 10.0,
            first: None,
            last: None,
        }
    }
}
pub struct Inputs {
    map: L1Map<usize, (Option<i64>, f64)>,
}
#[repr(C)]
pub struct Oracle {
    rows: Vec<[Price; 3]>,
    prefix: [u64; 8],
    settings: L1Map<Key, Settings>,
    gap: [u8; 18],
    on: bool,
    opaque: [u8; 165],
    excluded: L1Map<usize, u64>,
    caps: L1Map<usize, u64>,
    timers: L1Map<Key, Timer>,
}
#[repr(C)]
pub struct Asset {
    head: [u8; 29],
    decimals: u8,
    tail: [u8; 2],
}
#[repr(C)]
pub struct Meta {
    assets: Vec<Asset>,
    other: [u64; 7],
    dex: usize,
}
impl Asset {
    fn show(&self, px: u64) -> f64 {
        const SCALE: [f64; 7] = [1., 10., 100., 1000., 10000., 100000., 1000000.];
        px as f64 / SCALE[(6 - self.decimals) as usize]
    }
}
impl Meta {
    fn show(&self, k: usize, px: u64) -> f64 {
        self.find(k).unwrap().show(px)
    }
    fn find(&self, k: usize) -> Option<&Asset> {
        if k / 10000 == self.dex {
            self.assets.get(k % 10000)
        } else {
            None
        }
    }
}
fn wire(asset: usize) -> u32 {
    let (dex, index) = (asset / 10_000, asset % 10_000);
    if dex == 0 {
        return index as u32;
    }
    if dex > 9_989 {
        return u32::MAX;
    }
    (100_000 + dex * 10_000 + index) as u32
}
impl Oracle {
    #[inline(never)]
    pub fn batch(
        &mut self,
        mode: u8,
        now: &NaiveDateTime,
        meta: &Meta,
        inputs: Inputs,
        log: &mut Vec<String>,
    ) {
        let mut alarm = false;
        for (k, (value, band)) in inputs.map {
            let key = Key::Perp(k, Kind::Mark);
            let work = if self.excluded.contains_key(&k) {
                None
            } else {
                let Some(row) = self.rows.get_mut(k % 10_000) else {
                    continue;
                };
                let mut it = row.iter_mut();
                let (_, mark, external) =
                    (it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
                let cap = self.caps.get(&k).copied();
                let new = if let Some(c) = cap {
                    c.min(mark.px)
                } else {
                    let px = mark.px;
                    let cut = band.min(0.9);
                    let ext = external.px as f64;
                    let lo = units((1.0 - cut) * ext);
                    let hi = units((1.0 + band) * ext).max(1);
                    hi.min(px.max(lo).max(1))
                };
                (new != mark.px).then_some((mark, external, cap, new))
            };
            let Some((mark, external, cap, new)) = work else {
                self.timers.remove(&key);
                continue;
            };
            let on = self
                .settings
                .find(&{ key })
                .and_then(|s| s.on)
                .unwrap_or(self.on);
            match self.timers.entry(key).or_default().due(now, mode, k, on) {
                Act::Skip | Act::Mute => continue,
                Act::Write => {}
                Act::Report => {
                    let large = value.is_none_or(|v| v > 10_000_000_000_000);
                    let id = wire(k);
                    let old = meta.show(k, mark.px);
                    let clamped = meta.show(k, new);
                    let ext = meta.show(k, external.px);
                    let max = cap.map(|c| meta.show(k, c));
                    log.push(format!("Mark price clamped asset={id} mark_price={old} clamped_mark_price={clamped} external_perp_price={ext} max_mark_price={max:?}"));
                    if large {
                        alarm = true;
                    }
                }
            }
            if mark.px != new {
                mark.px = new;
                mark.time = *now;
            }
        }
        if alarm {
            alert(8);
        }
    }
}
#[cfg(not(test))]
mod heap;
fn main() {
    let f: fn(&mut Oracle, u8, &NaiveDateTime, &Meta, Inputs, &mut Vec<String>) = Oracle::batch;
    std::hint::black_box(f);
}
impl Timer {
    fn due(&mut self, now: &NaiveDateTime, mode: u8, k: usize, on: bool) -> Act {
        let first = self.first.get_or_insert(*now);
        self.last = Some(*now);
        let late = support::since(now, first);
        let limit = self.limit;
        if mode != 2 && late > limit {
            return if on { Act::Report } else { Act::Mute };
        }
        let quiet = !(late > limit) || (k == 125 || k == 135) || mode != 2;
        match quiet {
            false => {
                if on {
                    Act::Report
                } else {
                    Act::Mute
                }
            }
            true => {
                if on {
                    Act::Write
                } else {
                    Act::Skip
                }
            }
        }
    }
}

enum Act {
    Skip,
    Mute,
    Write,
    Report,
}

#[cfg(test)]
mod replay;
