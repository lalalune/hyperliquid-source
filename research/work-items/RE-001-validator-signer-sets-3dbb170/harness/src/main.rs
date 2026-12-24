//! Validator address sets mapped to signer address sets, as in node #115.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Address = [u8; 20];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, k: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v
                .binary_search_by(|(ek, _)| ek.cmp(k))
                .ok()
                .and_then(|i| v.get(i).map(|(_, val)| val)),
            Self::Large(m) => m.get(k),
        }
    }
}

/// Only the signer's place is known.
#[repr(C)]
pub struct ValidatorProfile {
    pub head: [u8; 0x3c],
    pub signer: Address,
    pub tail: [u64; 1],
}

#[repr(C)]
pub struct Staking {
    pub pad: [u8; 0xd0],
    pub profiles: L1Map<Address, ValidatorProfile>,
}

/// Stand-in for the node's error enum: its drop is a separate function there.
#[repr(u16)]
pub enum L1Error {
    V0(DropHolder, u128, [u64; 8]) = 0,
    V1(DropHolder, String) = 1,
    V2(Vec<String>, String) = 2,
    V3(String, String, String) = 3,
    V4(DropHolder, Vec<u8>) = 4,
    V5(DropHolder, Vec<u64>) = 5,
    MissingProfile = 0x95,
    MaxVariant = 300,
}

pub struct DropHolder(pub String);
impl Drop for DropHolder {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}

impl Staking {
    #[inline]
    pub fn profile(&self, validator: &Address) -> Result<&ValidatorProfile, L1Error> {
        self.profiles.get(validator).ok_or(L1Error::MissingProfile)
    }

    #[inline(never)]
    pub fn signers(&self, validators: &BTreeSet<Address>) -> BTreeSet<Address> {
        validators
            .iter()
            .filter_map(|v| self.profile(v).map(|p| p.signer).ok())
            .collect()
    }
}

fn main() {
    let s: &Staking = black_box(unsafe { &*(0x1000 as *const Staking) });
    let v = black_box(BTreeSet::<Address>::new());
    black_box(s.signers(&v));
    black_box(users::rows(black_box(&BTreeMap::new())));
    black_box(users::rows(black_box(&BTreeMap::new())));
}

/// A second user of the set's iterator in another module, as the node has many.
mod users {
    use super::{black_box, Address, BTreeMap};
    #[inline(never)]
    pub fn rows(m: &BTreeMap<Address, ()>) {
        for row in m {
            black_box(row);
        }
    }
}
