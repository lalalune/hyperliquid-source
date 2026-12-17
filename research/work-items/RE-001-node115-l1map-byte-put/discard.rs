// MIT. #115 byte-valued map update, ignoring the previous value.
#![allow(dead_code)]
#[path = "../RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/mod.rs"]
mod base;
#[cfg(not(test))]
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
use base::L1Map;
#[unsafe(no_mangle)]
pub fn update(map: &mut L1Map<u64, u8>, key: u64, v: u8) {
    map.put(key, v);
}
#[unsafe(no_mangle)]
pub fn flag(map: &mut L1Map<u64, bool>, key: u64, v: bool) {
    map.put(key, v);
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn put(&mut self, key: K, value: V) {
        match self.entry(key) {
            base::entry::Entry::Occupied(mut e) => {
                e.insert(value);
            }
            base::entry::Entry::Vacant(e) => {
                e.insert(value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn threshold_hit_then_miss() {
        let mut m = L1Map::Small(Default::default());
        for k in (0..64).rev() {
            update(&mut m, k, 2);
        }
        update(&mut m, 0, 255);
        let L1Map::Small(ref rows) = m else { panic!() };
        assert_eq!(rows[0], (0, 255));
        update(&mut m, u64::MAX, 1);
        update(&mut m, 63, 0);
        let L1Map::Large(t) = m else { panic!() };
        assert_eq!((t.len(), t[&0], t[&63], t[&u64::MAX]), (65, 255, 0, 1));
    }
    #[test]
    fn demotion_boundary() {
        for n in [31, 32] {
            let mut m = L1Map::Large((0..n).map(|i| (i, false)).collect());
            flag(&mut m, 1, true);
            match m {
                L1Map::Small(d) => {
                    assert_eq!(n, 31);
                    assert_eq!(d[1], (1, true))
                }
                L1Map::Large(t) => {
                    assert_eq!(n, 32);
                    assert!(t[&1])
                }
            }
        }
    }
}
