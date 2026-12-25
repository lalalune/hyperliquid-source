// SPDX-License-Identifier: MIT
//! #115 ELF VA 0x366e7a0. MIT reconstruction based on the earlier
//! RE-007-risk-oracle-margin-deviation probe. Only run with local doubles.
use books::*;
use std::mem::MaybeUninit;

mod tracker;
extern "Rust" {
    fn config(map: &PolicyMap, key: Key) -> Policy;
    fn resolve(meta: &Meta, id: u32) -> Resolution<'_>;
    fn external_discard(e: &mut Error);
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
    let lookup_key = *key;
    let val = o.0.lookup(lookup_key);
    if let Some(v) = val {
        if let (Some(px), Some(stored)) = (
            std::num::NonZeroU64::new(px),
            std::num::NonZeroU64::new(v.price),
        ) {
            let lo = stored.min(px).get();
            let hi = stored.max(px).get();
            let diff = hi as f64 / lo as f64 - 1.;
            if diff < threshold {
                tracker::clear(&mut o.3, &k);
                return None;
            }
        }
    }
    let result = tracker::update(&mut o.3, flag, time, key, amount, meta);
    Some((active, if result == 2 && active { 8 } else { 12 }))
}

fn main() {
    fixtures::exercise(evaluate, tracker::update);
}
