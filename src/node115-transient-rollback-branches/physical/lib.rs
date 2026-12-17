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
}
