#![forbid(unsafe_code)]
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[inline(never)]
fn main_ins(
    s: &mut BTreeSet<mid::profile::ValidatorProfile>,
    v: mid::profile::ValidatorProfile,
) -> bool {
    s.insert(v)
}

#[inline(never)]
fn main_drop(s: BTreeSet<mid::profile::ValidatorProfile>) {
    drop(s);
}

fn main() {
    black_box(mid::bvs::ds1 as fn(BTreeSet<String>));
    black_box(mid::bvs::ds2 as fn(BTreeSet<Vec<u8>>));
    black_box(mid::bvs::ds3 as fn(BTreeSet<(u64, String)>));
    black_box(mid::bvs::ds4 as fn(BTreeSet<(String, Vec<u64>)>));
    black_box(mid::bvs::ds5 as fn(BTreeSet<[String; 2]>));
    black_box(mid::bvs::ds6 as fn(BTreeSet<(u128, String, Vec<u8>)>));
    black_box(mid::bvs::bm1 as fn(&mut BTreeMap<u64, String>, u64, String) -> Option<String>);
    black_box(mid::bvs::bm2 as fn(&mut BTreeMap<String, Vec<u64>>, String, Vec<u64>) -> Option<Vec<u64>>);
    black_box(mid::bvs::bm3 as fn(&mut BTreeMap<[u8; 32], [u8; 64]>, [u8; 32], [u8; 64]) -> Option<[u8; 64]>);
    black_box(mid::bvs::bm4 as fn(&mut BTreeMap<u128, Vec<String>>, u128, Vec<String>) -> Option<Vec<String>>);
    black_box(mid::profile::de_p_json as fn(&str) -> _);
    black_box(mid::profile::de_p_rmp as fn(&[u8]) -> _);
    black_box(mid::profile::keep_tf as fn(String) -> _);
    black_box(mid::bvs::de_b_json as fn(&str) -> _);
    black_box(mid::bvs::de_b_rmp as fn(&[u8]) -> _);
    black_box(mid::bvs::ins_set as fn(&mut BTreeSet<mid::profile::ValidatorProfile>, mid::profile::ValidatorProfile) -> bool);
    black_box(mid::bvs::drop_set as fn(BTreeSet<mid::profile::ValidatorProfile>));
    black_box(main_ins as fn(&mut BTreeSet<mid::profile::ValidatorProfile>, mid::profile::ValidatorProfile) -> bool);
    black_box(main_drop as fn(BTreeSet<mid::profile::ValidatorProfile>));
    black_box(BTreeSet::<mid::profile::ValidatorProfile>::insert as fn(&mut BTreeSet<mid::profile::ValidatorProfile>, mid::profile::ValidatorProfile) -> bool);
    black_box(core::ptr::drop_in_place::<BTreeSet<mid::profile::ValidatorProfile>> as unsafe fn(*mut BTreeSet<mid::profile::ValidatorProfile>));
}
