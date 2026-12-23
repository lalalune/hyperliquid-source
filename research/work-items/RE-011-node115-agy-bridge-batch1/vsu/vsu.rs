#![allow(dead_code)]
extern crate dep;

use dep::U256;
use std::collections::BTreeSet;

#[cfg(jemalloc_shim)]
mod jemalloc_shim {
    use std::alloc::{GlobalAlloc, Layout};

    struct SizedAlloc;

    unsafe extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            unsafe {
                std::hint::assert_unchecked(l.size() != 0);
                if l.align() <= 16 && l.align() <= l.size() {
                    _rjem_malloc(l.size())
                } else {
                    _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
                }
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe {
                std::hint::assert_unchecked(!p.is_null());
                std::hint::assert_unchecked(l.size() != 0);
                let flags = if l.align() <= 16 && l.align() <= l.size() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                };
                _rjem_sdallocx(p, l.size(), flags);
            }
        }
    }

    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ValidatorEntry {
    pub power: u64,
    pub hot: [u8; 20],
    pub cold: [u8; 20],
}

#[repr(C)]
pub struct ValidatorSet {
    pub validators: BTreeSet<ValidatorEntry>,
    pub epoch: u64,
}

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct ValidatorSetUpdate {
    pub hot_addresses: Vec<[u8; 20]>,
    pub cold_addresses: Vec<[u8; 20]>,
    pub powers: Vec<U256>,
    pub epoch: U256,
}

#[inline(never)]
pub fn validator_set_to_update(vs: &ValidatorSet) -> ValidatorSetUpdate {
    let epoch = vs.epoch;
    let mut hot_addresses = Vec::new();
    let mut cold_addresses = Vec::new();
    let mut powers = Vec::new();
    for row in vs.validators.iter().rev() {
        let hot = row.hot;
        hot_addresses.push(hot);
        let cold = row.cold;
        cold_addresses.push(cold);
        powers.push(U256::from(row.power));
    }
    ValidatorSetUpdate {
        epoch: U256::from(epoch),
        hot_addresses,
        cold_addresses,
        powers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_validator_set() {
        let vs = ValidatorSet {
            validators: BTreeSet::new(),
            epoch: 7,
        };
        let u = validator_set_to_update(&vs);
        assert!(u.hot_addresses.is_empty());
        assert!(u.cold_addresses.is_empty());
        assert!(u.powers.is_empty());
        assert_eq!(u.epoch, U256([7, 0, 0, 0]));
    }

    #[test]
    fn descending_power_order() {
        let mut validators = BTreeSet::new();
        validators.insert(ValidatorEntry { power: 10, hot: [1u8; 20], cold: [2u8; 20] });
        validators.insert(ValidatorEntry { power: 50, hot: [3u8; 20], cold: [4u8; 20] });
        validators.insert(ValidatorEntry { power: 25, hot: [5u8; 20], cold: [6u8; 20] });
        let vs = ValidatorSet { validators, epoch: 42 };
        let u = validator_set_to_update(&vs);
        assert_eq!(u.epoch, U256([42, 0, 0, 0]));
        assert_eq!(u.powers, vec![U256([50, 0, 0, 0]), U256([25, 0, 0, 0]), U256([10, 0, 0, 0])]);
        assert_eq!(u.hot_addresses, vec![[3u8; 20], [5u8; 20], [1u8; 20]]);
        assert_eq!(u.cold_addresses, vec![[4u8; 20], [6u8; 20], [2u8; 20]]);
    }
}
