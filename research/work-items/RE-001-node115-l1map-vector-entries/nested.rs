// SPDX-License-Identifier: MIT
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
mod keys;
mod l1_map;
use keys::Hip3DeployActionVariant as Act;
use l1_map::L1Map;
use std::collections::BTreeSet;
type Key = [u8; 20];

pub struct Value(String, L1Map<Act, BTreeSet<Key>>, [u64; 3]);

#[unsafe(no_mangle)]
pub fn lookup(m: &mut L1Map<Key, Value>, key: Key, v: Value) -> Option<Value> {
    m.insert(key, v)
}

#[cfg(not(control))]
#[unsafe(no_mangle)]
pub fn step(i: &mut std::collections::btree_set::IntoIter<Key>) -> Option<Key> {
    i.next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_rows_survive_demotion() {
        assert_eq!(size_of::<Value>(), 80);
        assert_eq!(size_of::<(Key, Value)>(), 104);
        assert_eq!(std::mem::offset_of!(Value, 1), 24);
        for n in [0, 1, 31, 32] {
            let mut outer = L1Map::Large(
                (0..n).map(|i| {
                    let mut m = L1Map::new();
                    m.insert(Act::SetOracle, BTreeSet::from([[i; 20]]));
                    ([i; 20], Value(i.to_string(), m, [0; 3]))
                }).collect(),
            );
            let prior = lookup(&mut outer, [0; 20], Value("new".into(), L1Map::new(), [1; 3]));
            assert_eq!(outer.is_large(), n == 32);
            assert_eq!(prior.is_some(), n > 0);
            if let Some(v) = prior {
                assert_eq!(v.0, "0");
                assert!(v.1.get(&Act::SetOracle).unwrap().contains(&[0; 20]));
            }
        }
    }
}
