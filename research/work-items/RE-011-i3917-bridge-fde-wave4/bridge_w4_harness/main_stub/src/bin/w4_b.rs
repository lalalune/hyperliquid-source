#![forbid(unsafe_code)]

use base_stub::{
    sort_addresses, Address, L1Set, NoVoterA, NoVoterB, TrackerStub, Val32, ValidatorsStub,
    VoteDecisionWithVal, VoterKeyA, VoterKeyB, VoterSetsA,
};
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

#[derive(Clone, Copy)]
#[repr(align(8))]
struct Align8Bytes32([u8; 32]);

impl Align8Bytes32 {
    fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

// The two voting callees get a module, and so a codegen unit, of their own. The wrappers then call them
// without seeing that these stubs cannot unwind, as the #115 exception tables of 0x3f0e920 and 0x3f0eb10
// require: their first call-site row covers the call at +0x32 (#11364).
mod inner {
    use super::*;

    #[inline(never)]
    pub(super) fn vote_inner_bool(
        t: &mut TrackerStub,
        k: u64,
        v: &Val32,
        validator: &[u8; 32],
        validators: &ValidatorsStub,
    ) -> Option<VoterSetsA> {
        black_box((t, k, v, validator, validators));
        None
    }

    #[inline(never)]
    pub(super) fn vote_inner_val(
        t: &mut TrackerStub,
        k: &Align8Bytes32,
        v: &Val32,
        validator: &[u8; 32],
        validators: &ValidatorsStub,
        extra: u64,
    ) -> Option<VoteDecisionWithVal> {
        black_box((t, k, v, validator, validators, extra));
        None
    }
}
use inner::{vote_inner_bool, vote_inner_val};

#[inline(never)]
fn wrap_vote_bool(
    t: &mut TrackerStub,
    k: u64,
    v: &Val32,
    validator: &[u8; 32],
    validators: &ValidatorsStub,
) -> Option<u64> {
    vote_inner_bool(t, k, v, validator, validators).map(|_voters| k)
}

#[inline(never)]
fn wrap_vote_val(
    t: &mut TrackerStub,
    k: &Align8Bytes32,
    v: &Val32,
    validator: &[u8; 32],
    validators: &ValidatorsStub,
    extra: u64,
) -> Option<(Align8Bytes32, Align8Bytes32)> {
    vote_inner_val(t, k, v, validator, validators, extra).map(|dec| (*k, Align8Bytes32(dec.val)))
}

enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

struct MapIter<'a, K, V> {
    entries: Entries<'a, K, V>,
}

#[inline(never)]
fn next_large_map<'a, K, V>(entries: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    entries.next()
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(entries) => entries.next().map(|(k, v)| (k, v)),
            Entries::Large(entries) => next_large_map(entries),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Entries::Small(entries) => entries.size_hint(),
            Entries::Large(entries) => entries.size_hint(),
        }
    }
}

impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}

impl<K, V> L1Map<K, V> {
    fn iter(&self) -> MapIter<'_, K, V> {
        MapIter {
            entries: match self {
                L1Map::Small(entries) => Entries::Small(entries.iter()),
                L1Map::Large(entries) => Entries::Large(entries.iter()),
            },
        }
    }
}

struct Keys<'a>(MapIter<'a, Address, ()>);

impl<'a> Iterator for Keys<'a> {
    type Item = &'a Address;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, _)| k)
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

type ClonedKeys<'a> = std::iter::Cloned<Keys<'a>>;

fn cloned_keys<'a>(map: &'a L1Map<Address, ()>) -> ClonedKeys<'a> {
    Keys(map.iter()).cloned()
}

#[inline(never)]
fn collect_addr_set_1<'a>(map: &'a L1Map<Address, ()>) -> BTreeSet<Address> {
    let fp: fn(ClonedKeys<'a>) -> BTreeSet<Address> = BTreeSet::from_iter;
    black_box(fp)(cloned_keys(map))
}
#[inline(never)]
fn collect_addr_set_2(map: &L1Map<Address, ()>, out: &mut Vec<BTreeSet<Address>>) {
    out.push(cloned_keys(map).collect());
}
#[inline(never)]
fn collect_addr_vec_1<'a>(map: &'a L1Map<Address, ()>) -> Vec<Address> {
    let fp: fn(ClonedKeys<'a>) -> Vec<Address> = Vec::from_iter;
    black_box(fp)(cloned_keys(map))
}
#[inline(never)]
fn collect_addr_vec_2(map: &L1Map<Address, ()>, out: &mut Vec<Vec<Address>>) {
    out.push(cloned_keys(map).collect());
}
#[inline(never)]
fn keep_growth_general(a: &mut Vec<u64>, b: &mut Vec<u16>, n: usize) {
    a.reserve(n);
    b.reserve(n);
}

#[inline(never)]
fn touch_iter_vka_1(s: BTreeSet<VoterKeyA>) { let mut it = s.into_iter(); black_box(it.next()); }
#[inline(never)]
fn touch_iter_vka_2(s: BTreeSet<VoterKeyA>) { let mut it = s.into_iter(); black_box(it.next()); black_box(2u64); }
#[inline(never)]
fn touch_iter_vkb_1(s: BTreeSet<VoterKeyB>) { let mut it = s.into_iter(); black_box(it.next()); }
#[inline(never)]
fn touch_iter_vkb_2(s: BTreeSet<VoterKeyB>) { let mut it = s.into_iter(); black_box(it.next()); black_box(2u64); }
#[inline(never)]
fn touch_iter_nva_1(s: BTreeSet<NoVoterA>) { let mut it = s.into_iter(); black_box(it.next()); }
#[inline(never)]
fn touch_iter_nva_2(s: BTreeSet<NoVoterA>) { let mut it = s.into_iter(); black_box(it.next()); black_box(2u64); }
#[inline(never)]
fn touch_iter_nvb_1(s: BTreeSet<NoVoterB>) { let mut it = s.into_iter(); black_box(it.next()); }
#[inline(never)]
fn touch_iter_nvb_2(s: BTreeSet<NoVoterB>) { let mut it = s.into_iter(); black_box(it.next()); black_box(2u64); }
#[inline(never)]
fn touch_l1_nva(s: L1Set<NoVoterA>) { black_box(1u64); drop(s); }
#[inline(never)]
fn touch_l1_nvb(s: L1Set<NoVoterB>) { black_box(2u64); drop(s); }

fn main() {
    let mut t = black_box(TrackerStub(0));
    let k64 = black_box(0u64);
    let k32 = black_box(Align8Bytes32([0u8; 32]));
    black_box(k32.as_bytes());
    let v = black_box(Val32([0; 32]));
    let val = black_box([0u8; 32]);
    let vs = black_box(ValidatorsStub(0));
    let _ = black_box(wrap_vote_bool(&mut t, k64, &v, &val, &vs));
    let fp: fn(
        &mut TrackerStub,
        &Align8Bytes32,
        &Val32,
        &[u8; 32],
        &ValidatorsStub,
        u64,
    ) -> Option<(Align8Bytes32, Align8Bytes32)> = wrap_vote_val;
    let _ = black_box(black_box(fp)(&mut t, &k32, &v, &val, &vs, black_box(0)));

    let mut addrs = black_box(Vec::<Address>::new());
    sort_addresses(&mut addrs);
    let map = black_box(L1Map::Small(VecDeque::<(Address, ())>::new()));
    let _ = black_box(L1Map::Large(BTreeMap::<Address, ()>::new()));
    let _ = black_box(collect_addr_set_1(&map));
    let mut sets = black_box(Vec::new());
    collect_addr_set_2(&map, &mut sets);
    let _ = black_box(collect_addr_vec_1(&map));
    let mut vecs = black_box(Vec::new());
    collect_addr_vec_2(&map, &mut vecs);
    let mut g64 = black_box(Vec::<u64>::new());
    let mut g16 = black_box(Vec::<u16>::new());
    keep_growth_general(&mut g64, &mut g16, black_box(16));

    touch_iter_vka_1(black_box(BTreeSet::new()));
    touch_iter_vka_2(black_box(BTreeSet::new()));
    touch_iter_vkb_1(black_box(BTreeSet::new()));
    touch_iter_vkb_2(black_box(BTreeSet::new()));
    touch_iter_nva_1(black_box(BTreeSet::new()));
    touch_iter_nva_2(black_box(BTreeSet::new()));
    touch_iter_nvb_1(black_box(BTreeSet::new()));
    touch_iter_nvb_2(black_box(BTreeSet::new()));
    touch_l1_nva(black_box(L1Set::Small(VecDeque::new())));
    touch_l1_nvb(black_box(L1Set::Small(VecDeque::new())));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn btreeset_from_iter_deduplicates_and_sorts() {
        let a = [0x44u8; 20];
        let b = [0x01u8; 20];
        let mut dq = VecDeque::new();
        dq.push_back((a, ()));
        dq.push_back((b, ()));
        dq.push_back((a, ()));
        let small = L1Map::Small(dq);
        let s = collect_addr_set_1(&small);
        assert_eq!(s.into_iter().collect::<Vec<_>>(), vec![b, a]);
    }
}
