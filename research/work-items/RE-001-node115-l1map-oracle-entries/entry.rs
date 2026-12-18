// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
mod keys;
mod l1_map;

use keys::ReferenceOracleKey as Key;
use l1_map::{Entry, L1Map};

#[cfg(duration)]
#[repr(C)]
pub struct Value(f64, [u32; 6]);

#[cfg(not(duration))]
#[repr(C)]
pub struct Value(L1Map<[u8; 20], [u64; 3]>, [u64; 3]);

#[unsafe(no_mangle)]
pub fn lookup(m: &mut L1Map<Key, Value>, key: Key) -> Entry<'_, Key, Value> {
    m.entry(key)
}

#[cfg(not(duration))]
#[unsafe(no_mangle)]
pub fn keep() {
    std::hint::black_box(
        std::ptr::drop_in_place::<[(Key, Value)]> as unsafe fn(*mut [(Key, Value)]),
    );
}

type Drain = std::collections::btree_map::IntoIter<[u8; 20], [u64; 3]>;
#[cfg(not(duration))]
#[unsafe(no_mangle)]
pub fn step(i: &mut Drain) -> Option<([u8; 20], [u64; 3])> {
    i.next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value() -> Value {
        #[cfg(duration)]
        return Value(10.0, [0; 6]);
        #[cfg(not(duration))]
        return Value(L1Map::new(), [0; 3]);
    }

    #[test]
    fn hit_at_limit_and_promotion_on_miss() {
        assert_eq!(
            size_of::<(Key, Value)>(),
            if cfg!(duration) { 48 } else { 72 }
        );
        let mut m = L1Map::new();
        let key = |i| Key::Perp(i, keys::OracleKind::Mark);
        for i in (0..64).rev() {
            lookup(&mut m, key(i)).or_insert_with(value);
        }
        assert!(matches!(lookup(&mut m, key(0)), Entry::Occupied(_)));
        assert!(!m.is_large());
        lookup(&mut m, key(64)).or_insert_with(value);
        assert!(m.is_large());
        assert!(matches!(lookup(&mut m, key(64)), Entry::Occupied(_)));
    }

    #[test]
    fn small_tree_boundary() {
        for n in [31, 32] {
            let mut m = L1Map::Large(
                (0..n)
                    .map(|i| (Key::Perp(i, keys::OracleKind::Spot), value()))
                    .collect(),
            );
            let key = || Key::Special(keys::Special::NativePx);
            lookup(&mut m, key()).or_insert_with(value);
            assert_eq!(m.is_large(), n == 32);
            assert!(matches!(lookup(&mut m, key()), Entry::Occupied(_)));
            assert!(matches!(
                lookup(&mut m, Key::Special(keys::Special::UsdtUsdcPx)),
                Entry::Vacant(_)
            ));
        }
    }
}
