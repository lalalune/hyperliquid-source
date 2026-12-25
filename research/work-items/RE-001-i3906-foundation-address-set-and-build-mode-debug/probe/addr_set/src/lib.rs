#![forbid(unsafe_code)]
//! `BTreeSet<Address>::from_iter(array::IntoIter<Address, 2>)` for Node #115 `0x5349620` (454 B).
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[cfg(not(feature = "control_addr_len_16"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

#[cfg(feature = "control_addr_len_16")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 16]);

pub type Set = BTreeSet<Address>;

#[inline(never)]
pub fn arr2(a: [Address; 2]) -> Set {
    a.into_iter().collect()
}

#[inline(never)]
pub fn arr2_b(a: [Address; 2]) -> (Set, u64) {
    (a.into_iter().collect(), 1)
}

#[inline(never)]
pub fn arr2_ptr() -> fn(std::array::IntoIter<Address, 2>) -> Set {
    BTreeSet::from_iter
}

mod weight {
    use super::*;
    pub trait Weight {
        fn weigh(&self, x: u64) -> u64;
    }
    macro_rules! some {
        ($x:ident $($n:literal)*) => { $( $x = black_box($x.wrapping_add($n)); )* };
    }
    macro_rules! many {
        ($x:ident) => {
            some!($x 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50);
        };
    }
    macro_rules! ten {
        ($x:ident) => {
            many!($x); many!($x); many!($x); many!($x); many!($x);
            many!($x); many!($x); many!($x); many!($x); many!($x);
        };
    }
    macro_rules! weight {
        ($t:ty) => {
            impl Weight for $t {
                fn weigh(&self, mut x: u64) -> u64 {
                    ten!(x); ten!(x); ten!(x); ten!(x); x
                }
            }
        };
    }
    weight!(Vec<u8>);
    weight!(BTreeMap<u8, u8>);
    weight!(u8);
    pub fn keep() {
        black_box(<Vec<u8> as Weight>::weigh as *const ());
        black_box(<BTreeMap<u8, u8> as Weight>::weigh as *const ());
        black_box(<u8 as Weight>::weigh as *const ());
    }
}

pub fn keep() {
    weight::keep();
    black_box(arr2 as *const ());
    black_box(arr2_b as *const ());
    black_box(arr2_ptr() as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_sorted_and_deduplicated_addresses() {
        #[cfg(not(feature = "control_addr_len_16"))]
        let (a, b) = (Address([2u8; 20]), Address([1u8; 20]));
        #[cfg(feature = "control_addr_len_16")]
        let (a, b) = (Address([2u8; 16]), Address([1u8; 16]));

        let s = arr2([a, b]);
        let items: Vec<_> = s.into_iter().collect();
        assert_eq!(items, vec![b, a]);

        let dup = arr2([a, a]);
        assert_eq!(dup.len(), 1);
        assert!(dup.contains(&a));
    }
}
