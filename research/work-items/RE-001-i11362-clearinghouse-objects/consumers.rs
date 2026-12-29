// SPDX-License-Identifier: MIT
use std::hint::black_box;

#[inline(never)]
fn first<T: IntoIterator>(source: T) -> Option<T::Item> {
    source.into_iter().next()
}

#[inline(never)]
fn last<T: IntoIterator>(source: T) -> Option<T::Item>
where
    T::IntoIter: DoubleEndedIterator,
{
    source.into_iter().next_back()
}

#[inline(never)]
fn tail<T: IntoIterator>(source: T) -> usize {
    source.into_iter().skip(1).count()
}

fn retain<T: IntoIterator>()
where
    T::IntoIter: DoubleEndedIterator,
{
    black_box(first::<T> as *const ());
    black_box(last::<T> as *const ());
    black_box(tail::<T> as *const ());
}

fn keep_clearinghouse() {
    use exch::Perp;
    use oracle_hip3::{Clearinghouse, ReferenceOracleKey};
    use std::collections::BTreeSet;
    use trackers::{PerpAssetInfo, ReferenceOracleConfigChange};

    black_box(Vec::<Clearinghouse>::clone as *const ());
    black_box(Vec::<PerpAssetInfo>::clone as *const ());
    retain::<BTreeSet<Perp>>();
    retain::<BTreeSet<User>>();
    retain::<BTreeMap<Perp, Ntl>>();
    retain::<BTreeMap<Perp, Px>>();
    retain::<BTreeMap<Perp, f64>>();
    retain::<BTreeMap<User, Time>>();
    retain::<BTreeMap<ReferenceOracleKey, ReferenceOracleConfigChange>>();
}

const _: () = {
    use oracle_hip3::{Clearinghouse, MedianStreamTracker, Oracle, OraclePx};
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Clearinghouse>() == 0x510);
    assert!(offset_of!(Clearinghouse, oracle) == 0x148);
    assert!(size_of::<Oracle>() == 0x1b0);
    assert!(size_of::<OraclePx>() == 32);
    assert!(offset_of!(Oracle, msoe.e) == 0xb0);
    assert!(offset_of!(Oracle, lmpe) == 0xf0);
    assert!(offset_of!(Oracle, psro) == 0x110);
    assert!(offset_of!(Oracle, pmpo) == 0x130);
    assert!(offset_of!(Oracle, pmep) == 0x150);
    assert!(size_of::<MedianStreamTracker<Px>>() == 56);
    assert!(offset_of!(MedianStreamTracker<Px>, b) == 32);
    assert!(offset_of!(MedianStreamTracker<Px>, m) == 48);
};
