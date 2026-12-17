//! Node #115 transient address and slot table operations.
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

use core::hash::BuildHasher;
use hashbrown::{DefaultHashBuilder, HashTable, hash_table::OccupiedEntry};
type Addresses = HashTable<(Address, Slots)>;

#[derive(Default)]
pub struct Transient {
    table: Addresses,
    seed: DefaultHashBuilder,
}

/// #115 0x5be2460. A miss leaves the outer map untouched.
#[inline(never)]
pub fn existing_slots<'a>(map: &'a mut Transient, address: &Address) -> Option<&'a mut Slots> {
    if map.table.is_empty() {
        return None;
    }
    let hash = map.seed.hash_one(address);
    map.table
        .find_mut(hash, |(a, _)| address == a)
        .map(|pair| &mut pair.1)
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

/// #115 0x5be2e00. Both relocation paths use the same address writer.
#[inline(never)]
fn rehash_address(address: &Address, state: &mut <DefaultHashBuilder as BuildHasher>::Hasher) {
    core::hash::Hash::hash(address, state);
}

pub struct Reservation<'a>(&'a mut Addresses, u64, Address);
pub struct PresentAddress<'a>(OccupiedEntry<'a, (Address, Slots)>);
pub enum AddressEntry<'a> {
    Present(PresentAddress<'a>),
    Reserved(Reservation<'a>),
}

/// #115 0x5be1e70. Reserve on a miss, before materializing the inner map.
#[inline(never)]
pub fn address_entry(map: &mut Transient, address: Address) -> AddressEntry<'_> {
    // Hash by reference. By value moves the seed relocation from +0x14 to +0x1b.
    let hash = map.seed.hash_one::<&Address>(&address);
    match map.table.find_entry(hash, |pair| pair.0 == address) {
        Ok(entry) => AddressEntry::Present(PresentAddress(entry)),
        Err(absent) => {
            let table = absent.into_table();
            table.reserve(1, |pair| {
                use core::hash::Hasher;
                let mut state = map.seed.build_hasher();
                rehash_address(&pair.0, &mut state);
                state.finish()
            });
            AddressEntry::Reserved(Reservation(table, hash, address))
        }
    }
}

impl<'a> AddressEntry<'a> {
    #[inline(always)]
    pub fn or_default(self) -> &'a mut Slots {
        let entry = match self {
            AddressEntry::Present(PresentAddress(entry)) => entry,
            AddressEntry::Reserved(Reservation(table, hash, address)) => {
                // The reservation holds exclusive access since reserve(1).
                table.insert_unique(hash, (address, Slots::new()), |_| {
                    unreachable!("reserved bucket")
                })
            }
        };
        &mut entry.into_mut().1
    }
}

/// Apply journal tag 10. Return whether the record belongs to this handler.
/// The journal owner discards the displaced value on both paths.
pub fn rollback_transient_record(context: Option<&mut Transient>, record: &[u8; 88]) -> bool {
    if record[0] != 10 {
        return false;
    }
    let Some(map) = context else { return true };
    let address = Address(record[1..21].try_into().unwrap());
    let word = |offset: usize| {
        Lanes(core::array::from_fn(|i| {
            let start = offset + 8 * i;
            u64::from_le_bytes(record[start..start + 8].try_into().unwrap())
        }))
    };
    let key = word(24);
    let old = word(56);
    if old.0 == [0; 4] {
        erase_transient_slot(map, &address, &key);
    } else {
        restore_slot(address_entry(map, address).or_default(), key, old);
    }
    true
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
        let mut map = Transient::default();
        let address = Address(core::array::from_fn(|i| i as u8));
        assert!(existing_slots(&mut map, &address).is_none());
        assert_eq!(map.table.capacity(), 0);
        address_entry(&mut map, address).or_default();
        for bit in 0..160 {
            let mut other = address;
            other.0[bit / 8] ^= 1 << (bit % 8);
            assert!(existing_slots(&mut map, &other).is_none());
            address_entry(&mut map, other).or_default();
        }
        let key = Lanes([5; 4]);
        restore_slot(existing_slots(&mut map, &address).unwrap(), key, key);
        assert_eq!(map.table.len(), 161);
        for (a, slots) in &map.table {
            assert_eq!(slots.get(&key), (*a == address).then_some(&key));
        }
    }

    #[test]
    fn zero_rollback_projects_value_and_keeps_empty_address() {
        let mut map = Transient::default();
        let a = Address([0x42; 20]);
        let k = Lanes([1, 2, 3, 4]);
        assert_eq!(rollback_zero(None, &a, &k), None);
        assert_eq!(rollback_zero(Some(&mut map), &a, &k), None);
        assert!(map.table.is_empty());
        for v in [Lanes([0; 4]), Lanes([u64::MAX, 2, 7, 11])] {
            restore_slot(address_entry(&mut map, a).or_default(), k, v);
            assert_eq!(
                rollback_zero(Some(&mut map), &a, &Lanes([1, 2, 3, 5])),
                None
            );
            assert_eq!(rollback_zero(Some(&mut map), &a, &k), Some(v));
            assert_eq!(rollback_zero(Some(&mut map), &a, &k), None);
            assert_eq!(map.table.len(), 1);
            let slots = existing_slots(&mut map, &a).unwrap();
            assert!(slots.is_empty());
        }
    }

    #[test]
    fn vacancy_reserves_before_insertion_only_on_miss() {
        let mut map = Transient::default();
        let a = Address([0x5a; 20]);
        let mut deferred = hashbrown::HashMap::<Address, Slots>::new();
        assert!(matches!(
            deferred.entry(a),
            hashbrown::hash_map::Entry::Vacant(_)
        ));
        assert_eq!(deferred.capacity(), 0);
        assert!(matches!(
            address_entry(&mut map, a),
            AddressEntry::Reserved(_)
        ));
        assert!(map.table.is_empty());
        let capacity = map.table.capacity();
        assert!(capacity > 0);
        address_entry(&mut map, a).or_default();
        for i in 1..capacity {
            address_entry(&mut map, Address([i as u8; 20])).or_default();
        }
        assert_eq!(map.table.len(), capacity);
        assert!(matches!(
            address_entry(&mut map, a),
            AddressEntry::Present(_)
        ));
        assert_eq!(map.table.capacity(), capacity);
        let b = Address([0xff; 20]);
        let hash = map.seed.hash_one(b);
        let AddressEntry::Reserved(Reservation(table, actual, address)) =
            address_entry(&mut map, b)
        else {
            panic!()
        };
        assert_eq!((actual, address), (hash, b));
        assert!(table.capacity() > capacity);
        assert_eq!(table.len(), capacity);
        assert!(existing_slots(&mut map, &a).is_some());
        assert!(existing_slots(&mut map, &b).is_none());
    }
    #[test]
    fn reserve_reclaims_tombstones_through_half_capacity_only() {
        for (remaining, expected_capacity) in [(13, 28), (14, 56)] {
            let mut map = Transient::default();
            // Pick a full cluster for any process seed. 32 * 27 + 1
            // candidates guarantee 28 keys with the same initial bucket.
            let address = |i: u32| {
                let mut bytes = [0; 20];
                bytes[16..].copy_from_slice(&i.to_le_bytes());
                Address(bytes)
            };
            let mut counts = [0; 32];
            let bucket = |i| (map.seed.hash_one(address(i)) & 31) as usize;
            let last = (0..=864)
                .find(|&i| {
                    counts[bucket(i)] += 1;
                    counts[bucket(i)] == 28
                })
                .unwrap();
            let mut cluster = (0..=last).filter(|&i| bucket(i) == bucket(last));
            let keys: [Address; 28] = core::array::from_fn(|_| address(cluster.next().unwrap()));
            let slot = Lanes([7; 4]);
            for (i, &key) in keys.iter().enumerate() {
                let slots = address_entry(&mut map, key).or_default();
                slots.insert(slot, Lanes([i as u64; 4]));
            }
            assert_eq!(map.table.capacity(), 28);
            // Synthetic erases exercise the table contract. Journal tag 10
            // itself retains empty addresses.
            for &key in &keys[remaining..] {
                let hash = map.seed.hash_one(key);
                map.table
                    .find_entry(hash, |pair| pair.0 == key)
                    .unwrap()
                    .remove();
            }
            assert_eq!(map.table.capacity(), remaining);
            assert!(matches!(
                address_entry(&mut map, address(865)),
                AddressEntry::Reserved(_)
            ));
            assert_eq!(map.table.capacity(), expected_capacity);
            for (i, key) in keys.iter().enumerate() {
                let actual = existing_slots(&mut map, key).map(|slots| slots[&slot]);
                assert_eq!(actual, (i < remaining).then_some(Lanes([i as u64; 4])));
            }
        }
    }

    #[test]
    fn tag_ten_selects_only_record_fields_and_ignores_absent_context() {
        let mut map = Transient::default();
        let mut record = core::array::from_fn(|i| i as u8);
        let address = Address(core::array::from_fn(|i| (i + 1) as u8));
        let key = Lanes([
            0x1f1e1d1c1b1a1918,
            0x2726252423222120,
            0x2f2e2d2c2b2a2928,
            0x3736353433323130,
        ]);
        let old = Lanes([
            0x3f3e3d3c3b3a3938,
            0x4746454443424140,
            0x4f4e4d4c4b4a4948,
            0x5756555453525150,
        ]);
        for tag in 0..=u8::MAX {
            if tag != 10 {
                record[0] = tag;
                assert!(!rollback_transient_record(Some(&mut map), &record));
            }
        }
        assert!(map.table.is_empty());
        record[0] = 10;
        assert!(rollback_transient_record(None, &record));
        assert!(rollback_transient_record(Some(&mut map), &record));
        assert_eq!(
            existing_slots(&mut map, &address).unwrap().get(&key),
            Some(&old)
        );
        record[21..24].fill(0xff);
        record[56..].fill(0);
        assert!(rollback_transient_record(Some(&mut map), &record));
        assert!(existing_slots(&mut map, &address).unwrap().is_empty());
        record[20] ^= 1;
        assert!(rollback_transient_record(Some(&mut map), &record));
        assert_eq!(map.table.len(), 1);
    }
}
