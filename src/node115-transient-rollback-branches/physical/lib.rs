//! Node #115 transient inner table operations.
#![no_std]
#![forbid(unsafe_code)]
mod remove;
pub use remove::{Lanes, Slots, remove_hashed};

/// #115 0x5be1fd0. Restore the old value, returning the displaced word on a hit.
#[inline(never)]
pub fn restore_slot(slots: &mut Slots, key: Lanes, old: Lanes) -> Option<Lanes> {
    slots.insert(key, old)
}

/// Address bytes in journal order, without the padding before the slot key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl core::hash::Hash for Address {
    #[inline(always)]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        state.write_u64(u64::from_le_bytes(self.0[..8].try_into().unwrap()));
        state.write_u64(u64::from_le_bytes(self.0[8..16].try_into().unwrap()));
        state.write_u32(u32::from_le_bytes(self.0[16..].try_into().unwrap()));
    }
}

pub type Transient = hashbrown::HashMap<Address, Slots>;

/// #115 0x5be2460. A miss leaves the outer map untouched.
#[inline(never)]
pub fn existing_slots<'a>(map: &'a mut Transient, address: &Address) -> Option<&'a mut Slots> {
    map.get_mut(address)
}

/// #115 0x5be2d40. Preserve any buffered prefix in the caller's hasher.
#[inline(never)]
fn hash_slot(
    key: &Lanes,
    state: &mut <hashbrown::DefaultHashBuilder as core::hash::BuildHasher>::Hasher,
) {
    core::hash::Hash::hash(key, state);
}

/// #115 0x5be3340. Erasing the last slot leaves the address in place.
#[inline(never)]
fn erase_transient_slot(map: &mut Transient, address: &Address, key: &Lanes) -> Option<Lanes> {
    use core::hash::{BuildHasher, Hasher};
    let slots = existing_slots(map, address)?;
    let hash = {
        let mut state = slots.hasher().build_hasher();
        hash_slot(key, &mut state);
        state.finish()
    };
    remove_hashed(slots, hash, key).map(|(_, value)| value)
}

/// Zero-old branch of journal tag 10. No context means no change.
pub fn rollback_zero(map: Option<&mut Transient>, address: &Address, key: &Lanes) -> Option<Lanes> {
    erase_transient_slot(map?, address, key)
}
#[cfg(test)]
mod tests {
    use super::*;
    use core::hash::BuildHasher;

    #[test]
    fn grow_replace_then_erase() {
        let mut slots = Slots::new();
        for i in 0..1024 {
            let key = Lanes([i, !i, 0, i << 54]);
            assert_eq!(restore_slot(&mut slots, key, Lanes([i; 4])), None);
        }
        for i in (0..1024).rev() {
            let key = Lanes([i, !i, 0, i << 54]);
            let value = Lanes([!i, i, 3, 4]);
            assert_eq!(restore_slot(&mut slots, key, value), Some(Lanes([i; 4])));
            assert_eq!(slots.len(), i as usize + 1);
            let hash = slots.hasher().hash_one(key);
            assert_eq!(remove_hashed(&mut slots, hash, &key), Some((key, value)));
        }
        assert!(slots.is_empty());
    }
    #[test]
    fn lookups_preserve_membership_and_distinguish_every_address_bit() {
        let mut map = Transient::new();
        let address = Address(core::array::from_fn(|i| i as u8));
        assert!(existing_slots(&mut map, &address).is_none());
        assert_eq!(map.capacity(), 0);
        map.insert(address, Slots::new());
        for bit in 0..160 {
            let mut other = address;
            other.0[bit / 8] ^= 1 << (bit % 8);
            assert!(existing_slots(&mut map, &other).is_none());
            map.insert(other, Slots::new());
        }
        let key = Lanes([5; 4]);
        restore_slot(existing_slots(&mut map, &address).unwrap(), key, key);
        assert_eq!(map.len(), 161);
        for (a, slots) in &map {
            assert_eq!(slots.get(&key), (*a == address).then_some(&key));
        }
    }

    #[test]
    fn zero_rollback_projects_value_and_keeps_empty_address() {
        let mut map = Transient::new();
        let a = Address([0x42; 20]);
        let k = Lanes([1, 2, 3, 4]);
        assert_eq!(rollback_zero(None, &a, &k), None);
        assert_eq!(rollback_zero(Some(&mut map), &a, &k), None);
        assert!(map.is_empty());
        let mut slots = Slots::new();
        for v in [Lanes([0; 4]), Lanes([u64::MAX, 2, 7, 11])] {
            restore_slot(&mut slots, k, v);
            map.insert(a, slots);
            assert_eq!(
                rollback_zero(Some(&mut map), &a, &Lanes([1, 2, 3, 5])),
                None
            );
            assert_eq!(rollback_zero(Some(&mut map), &a, &k), Some(v));
            assert_eq!(rollback_zero(Some(&mut map), &a, &k), None);
            assert_eq!(map.len(), 1);
            slots = map.remove(&a).unwrap();
            assert!(slots.is_empty());
        }
    }
}
