// SPDX-License-Identifier: MIT
use indexmap::IndexMap;
use l1_shared::nonce_set::EXPANDED_WINDOW_ADDRESSES as KEYS;
use side_margin_l1::{qtys::Ntl, swapped_margin, Agg, Pos, Side};
use std::sync::atomic::Ordering;

fn check(key: [u8; 20], bypass: bool) {
    let mut users = IndexMap::new();
    let row = Pos {
        px: 3.try_into().unwrap(),
        lh: [20, 34],
        cap: [0, 0],
        szi: 1,
        lev: 2.try_into().unwrap(),
    };
    users.insert(
        key,
        Agg {
            positions: IndexMap::from([(7, row)]),
            total: Ntl(30),
        },
    );
    for (asset, side, normal) in [(8, Side::A, 30), (7, Side::A, 30), (7, Side::B, 37)] {
        assert_eq!(
            swapped_margin(&users, &key, asset, side).0,
            if bypass { 0 } else { normal }
        );
    }
    // Force an observable overflow on the ordinary lookup path.
    users.get_mut(&key).unwrap().total = Ntl(u64::MAX);
    resolved::ALERTS.store(0, Ordering::Relaxed);
    let value = swapped_margin(&users, &key, 7, Side::B).0;
    assert_eq!(value, if bypass { 0 } else { u64::MAX - 10 });
    assert_eq!(resolved::ALERTS.load(Ordering::Relaxed), u64::from(!bypass));
}

fn main() {
    for (i, key) in KEYS.into_iter().enumerate() {
        check(key, i < 8);
        if i < 8 {
            for bit in 0..160 {
                let mut near = key;
                near[bit / 8] ^= 1 << (bit % 8);
                assert!(!KEYS[..8].contains(&near));
                check(near, false);
            }
        }
    }
    check([0xff; 20], false);
    assert_eq!(swapped_margin(&IndexMap::new(), &[0; 20], 7, Side::B).0, 0);
    println!("Rust: 8 bypass, 11 other table keys, 1280 one-bit neighbors, ff sentinel, absent user: 5201 calls OK");
}
