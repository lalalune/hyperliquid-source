// SPDX-License-Identifier: MIT
//! #115 ELF VA 0x366e7a0. Refines the evaluator of RE-007-risk-deviation-115,
//! whose books, tracker and fixtures sources it uses. Only run with local doubles.
use books::*;
use std::mem::MaybeUninit;

mod tracker;
extern "Rust" {
    fn config(map: &PolicyMap, key: Key) -> Policy;
    fn resolve(meta: &Meta, id: u32) -> Resolution<'_>;
    fn external_discard(e: &mut Error);
}

#[inline(always)]
fn price(prices: &Prices, key: Key) -> Option<u64> {
    prices.lookup(key).map(|v| v.price)
}
/// Larger over smaller, minus one. Both prices are nonzero here.
#[inline(always)]
fn deviation(a: u64, b: u64) -> f64 {
    let (lo, hi) = (a.min(b), a.max(b));
    hi as f64 / lo as f64 - 1.
}

// Model the direct call. Tag 100 requires no payload cleanup in #115.
#[inline(never)]
unsafe fn discard(e: &mut Error) {
    external_discard(e)
}
/// # Safety
/// Requires compatible implementations of the external calls and the
/// tracker lifetime and elapsed-time contracts documented on update.
#[no_mangle]
pub unsafe fn evaluate(o: &mut Oracle, mut r: Request) -> Option<(bool, u8)> {
    let flag = r.6;
    let key = &mut r.1;
    let k = *key;
    let px = r.4;
    let amount = r.0;
    let meta = r.3;
    let time = &r.5;
    let policy = config(&o.2, k);
    let active = match policy.2 {
        Mode::Active => policy.3,
        Mode::Passive => false,
        Mode::Disabled => return None,
    };
    let floor = match k {
        Key::Special(_) => 0.,
        Key::Perp(i, _) => match meta.0.get(i % 10_000) {
            None => {
                discard(&mut Error {
                    tag: 100,
                    index: i,
                    other: MaybeUninit::uninit(),
                });
                0.05
            }
            Some(asset) => {
                let tiers = resolve(meta, asset.1).1;
                let first = match tiers {
                    Map::Small(rows) => rows.front().map(|x| &x.1),
                    Map::Tree(tree) => tree.first_key_value().map(|x| x.1),
                };
                1.0 / first.map_or(3., |t| t.leverage as f64)
            }
        },
    };
    let threshold = policy.1.max(floor);
    if let Some(stored) = price(&o.0, *key) {
        if px != 0 && stored != 0 && deviation(stored, px) < threshold {
            tracker::clear(&mut o.3, &k);
            return None;
        }
    }
    // The default pair exists before the tracker call and is then overwritten.
    let mut out = (active, 12);
    if tracker::update(&mut o.3, flag, time, key, amount, meta) == 2 && active {
        out.1 = 8;
    }
    Some(out)
}

fn main() {
    fixtures::exercise(evaluate, tracker::update);
}
