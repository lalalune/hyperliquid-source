#[cfg(not(limbs))]
use ruint::aliases::U256;
use std::collections::BTreeMap;
#[cfg(not(limbs))]
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone)]
pub struct Key {
    address: [u8; 20],
    slot: U256,
}
#[cfg(not(wide))]
type V = [u64; 2];
#[cfg(wide)]
type V = [u64; 3];
#[no_mangle]
pub fn put(map: &mut BTreeMap<Key, V>, key: Key, v: V) {
    map.entry(key).or_insert(v);
}
#[no_mangle]
pub fn get(map: &BTreeMap<Key, V>, key: &Key) -> Option<V> {
    map.get(key).copied()
}
#[no_mangle]
pub fn set(map: &mut BTreeMap<Key, V>, key: Key, v: V) {
    map.insert(key, v);
}
#[no_mangle]
pub fn entry(
    map: &mut BTreeMap<Key, V>,
    key: Key,
) -> std::collections::btree_map::Entry<'_, Key, V> {
    map.entry(key)
}
#[no_mangle]
pub fn first<'a>(map: &'a mut BTreeMap<Key, V>, key: &Key) -> Option<&'a mut V> {
    map.get_mut(key)
}
#[no_mangle]
pub fn erase(map: &mut BTreeMap<Key, V>, key: &Key) -> Option<V> {
    map.remove(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(byte: u8, slot: U256) -> Key {
        Key {
            address: [byte; 20],
            slot,
        }
    }
    #[test]
    fn address_precedes_number() {
        assert_eq!(std::mem::size_of::<Key>(), 56);
        assert_eq!(std::mem::offset_of!(Key, address), 32);
        assert_eq!(std::mem::offset_of!(Key, slot), 0);
        assert!(key(0, U256::MAX) < key(1, U256::ZERO));
        for i in [64, 128, 192] {
            let high = U256::from(1) << i;
            assert!(key(1, high - U256::from(1)) < key(1, high));
        }
    }
    #[test]
    fn existing_and_missing_slots() {
        let mut m = BTreeMap::new();
        assert!(get(&m, &key(2, U256::ZERO)).is_none());
        for i in (0u64..160).rev() {
            put(&mut m, key(2, U256::from(i * 2)), [i, 0]);
        }
        for i in 0u64..160 {
            let k = key(2, U256::from(i * 2));
            put(&mut m, k.clone(), [0, 1]);
            assert_eq!(get(&m, &k), Some([i, 0]));
            assert!(get(&m, &key(2, U256::from(i * 2 + 1))).is_none());
        }
        let zero = key(2, U256::ZERO);
        *first(&mut m, &zero).unwrap() = [7, 9];
        assert_eq!(erase(&mut m, &zero), Some([7, 9]));
        assert!(erase(&mut m, &zero).is_none());
        assert!(matches!(
            entry(&mut m, zero.clone()),
            std::collections::btree_map::Entry::Vacant(_)
        ));
        set(&mut m, zero.clone(), [1, 3]);
        assert!(matches!(
            entry(&mut m, zero),
            std::collections::btree_map::Entry::Occupied(_)
        ));
    }
}

// Same field offsets, derived ordering follows the limb array first.
#[cfg(limbs)]
#[repr(C)]
#[derive(Ord, PartialOrd, Eq, PartialEq, Clone)]
pub struct Key {
    slot: [u64; 4],
    address: [u8; 20],
}
