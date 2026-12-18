// SPDX-License-Identifier: MIT
//! Static #115 probe. Only the observed fields of each layout are modeled.
use books::*;
use std::collections::BTreeMap;

#[repr(C)]
pub struct Oracle(Prices, [u64; 4], [u64; 7], [u64; 4]);
#[repr(C)]
pub struct Policy(f64, f64, Option<Active>);
#[repr(u8)]
pub enum Active {
    Active(bool),
    Passive,
}
#[repr(C)]
pub struct Current {
    tag: u16,
    price: std::mem::MaybeUninit<u64>,
    opaque: std::mem::MaybeUninit<[u64; 13]>,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Stamp(u32, u32, u32);
#[repr(C)]
pub struct Tracker {
    limit: f64,
    first: Stamp,
    last: Stamp,
}
// Distinct by-value temporaries preserve the three observed key copies.
// Their opaque tails are never read here.
type Entry = [u64; 9];
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct SpecialKey(u8, Special, std::mem::MaybeUninit<[u8; 14]>);
#[repr(C, align(8))]
pub struct EntryKey(u8, Special, std::mem::MaybeUninit<[u8; 14]>);
#[repr(C, align(8))]
pub struct ClearKey(u8, Special, std::mem::MaybeUninit<[u8; 14]>);
extern "Rust" {
    fn current(which: Special, proposed: f64) -> Current;
    fn config(map: &[u64; 7], key: SpecialKey) -> Policy;
    fn external_discard(e: &mut Current);
    fn external_clear(map: &mut [u64; 4], key: &ClearKey) -> [u64; 5];
    fn external_entry(map: &mut [u64; 4], key: EntryKey) -> Entry;
    fn external_ensure(entry: Entry) -> *mut Tracker;
    fn elapsed(now: &Stamp, start: &Stamp) -> (i64, i32);
    #[track_caller]
    fn alert(code: u8);
}
#[inline(never)]
unsafe fn clear(map: &mut [u64; 4], key: &ClearKey) -> [u64; 5] {
    external_clear(map, key)
}
#[inline(never)]
unsafe fn discard(e: &mut Current) {
    external_discard(e)
}
#[inline(never)]
unsafe fn entry(map: &mut [u64; 4], key: EntryKey) -> Entry {
    external_entry(map, key)
}
#[inline(never)]
unsafe fn ensure(e: Entry) -> *mut Tracker {
    external_ensure(e)
}
/// # Safety
/// Requires the unresolved callees to satisfy the modeled ABI and pointer contracts.
#[no_mangle]
pub unsafe fn evaluate(
    o: &mut Oracle,
    now: &Stamp,
    _flag: u8,
    which: Special,
    proposed: f64,
    _old: f64,
    _base: *const u8,
) -> bool {
    let value = {
        let mut c = current(which, proposed);
        let tag = c.tag;
        let px = c.price;
        if tag != 418 {
            discard(&mut c);
            None
        } else {
            Some(px.assume_init())
        }
    };
    let k = ClearKey(0, which, std::mem::MaybeUninit::uninit());
    let p = config(&o.2, SpecialKey(0, which, std::mem::MaybeUninit::uninit()));
    let active = match p.2 {
        Some(Active::Active(b)) => b,
        Some(Active::Passive) => false,
        None => return false,
    };
    let threshold = p.1.max(0.);
    if let Some(v) = lookup(&o.0, which) {
        if v.price != 0 {
            if let Some(px) = value {
                let lo = v.price.min(px);
                let hi = v.price.max(px);
                let diff = hi as f64 / lo as f64 - 1.;
                if diff < threshold {
                    clear(&mut o.3, &k);
                    return false;
                }
            }
        }
    }
    let t = &mut *ensure(entry(
        &mut o.3,
        EntryKey(0, which, std::mem::MaybeUninit::uninit()),
    ));
    if t.first.0 == 0 {
        t.first = *now;
    }
    t.last = *now;
    // Convert the normalized negative pair to a signed remainder.
    let (secs, ns) = elapsed(now, &t.first);
    let borrow = (secs < 0) & (ns > 0);
    let whole = secs.wrapping_add(borrow as i64);
    let part = if borrow { ns - 1_000_000_000 } else { ns };
    let seconds = (whole as f64 + part as f64 / 1e9).max(0.);
    let duration = if seconds.is_finite() { seconds } else { 0. };
    if duration > t.limit {
        if !active {
            return false;
        }
        alert(8);
    }
    active
}
fn main() {
    use std::hint::black_box;
    type M = BTreeMap<Key, Value>;
    black_box(M::get::<Key> as *const ());
    black_box(M::get_mut::<Key> as *const ());
    black_box(M::contains_key::<Key> as *const ());
    black_box(M::entry as *const ());
    black_box(M::remove::<Key> as *const ());
    black_box(clear as *const ());
    black_box(entry as *const ());
    black_box(ensure as *const ());
    black_box(discard as *const ());
    black_box(evaluate as *const ());
}
