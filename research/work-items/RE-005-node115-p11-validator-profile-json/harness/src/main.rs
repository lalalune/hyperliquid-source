// serde_json instances of ValidatorProfile::serialize (source shape from RE-005-i3912-validator-set-rmp/set.rs):
// the profile is written as the string "{power}-{validator}-{signer}".
use p11_validator_profile_json::{Address, Power};
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ValidatorProfile {
    power: Power,
    validator: Address,
    signer: Address,
}
mod profile {
    use super::*;
    impl Serialize for ValidatorProfile {
        #[inline(never)]
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let Self { power, validator, signer } = *self;
            s.serialize_str(&format!("{power}-{validator}-{signer}"))
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BorrowedProfile {
    power: Power,
    validator: Address,
    signer: Address,
}
impl Serialize for BorrowedProfile {
    #[inline(never)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Self { power, validator, signer } = self;
        s.serialize_str(&format!("{power}-{validator}-{signer}"))
    }
}
#[derive(Serialize)]
pub struct ValidatorSet {
    profiles: BTreeSet<ValidatorProfile>,
    borrowed: BTreeSet<BorrowedProfile>,
    keyed: BTreeMap<ValidatorProfile, u64>,
    names: Vec<String>,
    tag: Tag,
    epoch: u64,
}
/// Other string writers of the same JSON serializers (build device: keeps format_escaped_str_contents shared).
pub struct Tag(pub u64);
impl Serialize for Tag {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}
pub fn compact(v: &ValidatorSet) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(v)
}
pub fn pretty(v: &ValidatorSet) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(v)
}
/// Build device: Vec growth for several element layouts, so RawVecInner::reserve keeps its layout arguments.
pub fn grow(a: &mut Vec<u64>, b: &mut Vec<[u8; 3]>, c: &mut Vec<u32>, n: usize) {
    a.reserve(n);
    b.reserve(n);
    c.reserve(n);
}
fn main() {
    black_box(compact as fn(&_) -> _);
    black_box(pretty as fn(&_) -> _);
    black_box(grow as fn(&mut _, &mut _, &mut _, _));
}
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
