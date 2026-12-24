//! Other users of the same library functions. They are not part of the node. They
//! keep those functions out of line and set the size of the codegen units.
use super::*;
use std::hash::{BuildHasher, Hasher, RandomState};

pub mod validators {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn remove(map: &mut IndexMap<Address, Validator>, address: &Address) -> bool {
        map.swap_remove(address).is_some()
    }
    #[unsafe(no_mangle)]
    pub fn insert(map: &mut IndexMap<Address, Validator>, address: Address, validator: Validator) {
        map.insert(address, validator);
    }
    #[unsafe(no_mangle)]
    pub fn known(map: &IndexMap<Address, Validator>, address: &Address) -> bool {
        map.contains_key(address)
    }
    #[unsafe(no_mangle)]
    pub fn pending(map: &IndexMap<Address, Validator>, address: &Address) -> u64 {
        map.get(address).map_or(0, |validator| validator.pending)
    }
}

pub mod voters {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn each(voters: BTreeSet<Address>, visit: fn(Address)) {
        for address in voters {
            visit(address)
        }
    }
}

pub mod hashes {
    use super::*;

    #[unsafe(no_mangle)]
    pub fn one(state: &RandomState, bytes: &[u8; 32]) -> u64 {
        let mut hasher = state.build_hasher();
        hasher.write(bytes);
        hasher.finish()
    }
    #[unsafe(no_mangle)]
    pub fn two(state: &RandomState, bytes: &[u8]) -> u64 {
        let mut hasher = state.build_hasher();
        hasher.write(bytes);
        hasher.write(bytes);
        hasher.finish()
    }
}

/// Functions that only have a size. With eight in one unit and 45 in the other,
/// the compiler puts the library functions into the units described in the README.
macro_rules! mixers {
    ($($name:ident $start:literal $factor:literal $turn:literal,)*) => {$(
        #[unsafe(no_mangle)]
        pub fn $name(words: &mut [u64; 64], at: usize) -> u64 {
            let mut sum = $start;
            for word in words.iter_mut() {
                *word = word.wrapping_mul($factor).rotate_left($turn);
                sum ^= *word;
            }
            words[at].wrapping_add(sum)
        }
    )*};
}

pub mod mixers_a {
    mixers! {
        mix_a0 0 3 1, mix_a1 1 5 2, mix_a2 2 7 3, mix_a3 3 9 4, mix_a4 4 11 5, mix_a5 5 13 6, mix_a6 6 15 7,
        mix_a7 7 17 8,
    }
}

pub mod mixers_b {
    mixers! {
        mix_b0 0 3 1, mix_b1 1 5 2, mix_b2 2 7 3, mix_b3 3 9 4, mix_b4 4 11 5, mix_b5 5 13 6, mix_b6 6 15 7,
        mix_b7 7 17 8, mix_b8 8 19 9, mix_b9 9 21 10, mix_b10 10 23 11, mix_b11 11 25 12, mix_b12 12 27 13,
        mix_b13 13 29 14, mix_b14 14 31 15, mix_b15 15 33 16, mix_b16 16 35 17, mix_b17 17 37 18,
        mix_b18 18 39 19, mix_b19 19 41 20, mix_b20 20 43 21, mix_b21 21 45 22, mix_b22 22 47 23,
        mix_b23 23 49 24, mix_b24 24 51 25, mix_b25 25 53 26, mix_b26 26 55 27, mix_b27 27 57 28,
        mix_b28 28 59 29, mix_b29 29 61 30, mix_b30 30 63 31, mix_b31 31 65 32, mix_b32 32 67 33,
        mix_b33 33 69 34, mix_b34 34 71 35, mix_b35 35 73 36, mix_b36 36 75 37, mix_b37 37 77 38,
        mix_b38 38 79 39, mix_b39 39 81 40, mix_b40 40 83 41, mix_b41 41 85 42, mix_b42 42 87 43,
        mix_b43 43 89 44, mix_b44 44 91 45,
    }
}
