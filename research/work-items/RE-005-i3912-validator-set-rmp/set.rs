use serde::{Serialize, Serializer};
use std::{collections::BTreeSet, hint::black_box};

use display::{Address, Power};
type Set = BTreeSet<ValidatorProfile>;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ValidatorProfile {
    power: Power,
    validator: Address,
    signer: Address,
}
mod profile {
    use super::*;
    impl Serialize for ValidatorProfile {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let Self {
                power,
                validator,
                signer,
            } = *self;
            s.serialize_str(&format!("{power}-{validator}-{signer}"))
        }
    }
}
#[derive(Serialize)]
struct ValidatorSet {
    profiles: BTreeSet<ValidatorProfile>,
    epoch: u64,
}
type Writer = rmp_serde::Serializer<Vec<u8>>;
type Error = rmp_serde::encode::Error;
fn write(v: &ValidatorSet, s: &mut Writer) -> Result<(), Error> {
    v.serialize(s)
}
fn main() {
    black_box(more::sets as fn(&_, &mut _) -> _);
    black_box(other::sum as fn(&Set) -> _);
    black_box(other::copy as fn(&Set) -> _);
    black_box(other::write as fn(&mut _, _) -> _);
    black_box(other::next as fn(&mut std::collections::btree_set::Iter<'_, ValidatorProfile>) -> _);

    black_box(write as fn(_, _) -> _);
    black_box(rmp_serde::to_vec::<ValidatorSet> as fn(&_) -> _);
    black_box(rmp_serde::to_vec_named::<ValidatorSet> as fn(&_) -> _);
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(10));
    black_box(words);
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod other {
    pub fn sum(s: &Set) -> u64 {
        s.iter().map(|a| a.power.0).sum()
    }
    pub fn copy(s: &Set) -> Vec<ValidatorProfile> {
        s.iter().copied().collect()
    }
    use super::*;
    use serde::ser::SerializeSeq;
    pub fn next(
        it: &mut std::collections::btree_set::Iter<'_, ValidatorProfile>,
    ) -> Option<ValidatorProfile> {
        it.next().copied()
    }
    pub fn write(w: &mut Vec<u8>, x: u64) -> Result<Vec<u8>, rmp_serde::encode::Error> {
        let mut a = rmp_serde::Serializer::new(Vec::new());
        let mut b = rmp_serde::Serializer::new(w);
        for n in [None, Some(x as usize)] {
            let mut u = a.serialize_seq(n)?;
            let mut v = b.serialize_seq(n)?;
            u.serialize_element(&x)?;
            v.serialize_element(&x)?;
            u.end()?;
            v.end()?;
        }
        Ok(a.into_inner())
    }
}
mod more {
    use super::*;
    pub fn sets(v: &(BTreeSet<u32>, BTreeSet<u64>), s: &mut Writer) -> Result<(), Error> {
        v.serialize(s)
    }
}
