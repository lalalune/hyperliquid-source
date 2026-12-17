//! Physical inner table for transient rollback. The address lookup is external.
use hashbrown::{HashMap, hash_map::RawEntryMut};

/// Four little-endian lanes. Feed individual integers, without a slice length.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Lanes(pub [u64; 4]);

impl core::hash::Hash for Lanes {
    #[inline(always)]
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        state.write_u64(self.0[0]);
        state.write_u64(self.0[1]);
        state.write_u64(self.0[2]);
        state.write_u64(self.0[3]);
    }
}

pub type Slots = HashMap<Lanes, Lanes>;

/// #115 0x5be1140. The caller supplies the hash for this table's seed.
/// A stale hash can miss an existing entry.
#[inline(never)]
pub fn remove_hashed(slots: &mut Slots, hash: u64, key: &Lanes) -> Option<(Lanes, Lanes)> {
    match slots.raw_entry_mut().from_key_hashed_nocheck(hash, key) {
        RawEntryMut::Occupied(entry) => Some(entry.remove_entry()),
        RawEntryMut::Vacant(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::hash::BuildHasher;

    #[test]
    fn remove_returns_both_words_and_checks_all_lanes() {
        let mut slots = Slots::with_capacity(64);
        let key = Lanes([1, 2, 3, 4]);
        let value = Lanes([5, 6, 7, 8]);
        let hash = slots.hasher().hash_one(key);
        assert_eq!(remove_hashed(&mut slots, hash, &key), None);
        slots.insert(key, value);
        for bit in 0..256 {
            let mut other = key;
            other.0[bit / 64] ^= 1 << (bit % 64);
            assert_eq!(remove_hashed(&mut slots, hash, &other), None);
        }
        assert_eq!(remove_hashed(&mut slots, hash ^ (1 << 63), &key), None);
        assert_eq!(remove_hashed(&mut slots, hash, &key), Some((key, value)));
        assert_eq!(remove_hashed(&mut slots, hash, &key), None);
        assert!(slots.is_empty());
    }
}
