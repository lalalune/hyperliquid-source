#![allow(dead_code, unused_imports)]
#[path = "../common.rs"]
mod common;
use common::*;

fn main() {
    next::<Q<U>, u64>(); next::<Q<u64>, u64>(); next::<Q<U>, ()>(); next::<Q<H>, u8>(); next::<Q<U>, u8>();
    next::<Q<W<4>>, u64>(); next::<Q<u64>, W<11>>(); next::<Q<U>, W<2>>(); next::<Q<u64>, W<6>>(); next::<Q<u64>, W<3>>();
    next::<Q<u32>, W<4>>(); next::<Q<u64>, u8>(); keep::<L1<Q<u32>, W<4>>>(); keep::<L1<Q<u64>, u8>>();
    keep::<OO<L1<Q<U>, u64>>>();
    keep::<Option<L1<Q<U>, u64>>>();
    keep::<S3<W<2>, L1<U, W<2>>, BTreeSet<Q<U>>>>();
    keep::<L1<Q<u64>, u64>>();
    keep::<Option<L1<Q<u64>, u64>>>();
    keep::<S2<W<3>, L1<Q<u64>, u64>>>();
    keep::<S2<W<3>, OO<L1<Q<u64>, u64>>>>();
    keep::<L1<Q<H>, u8>>();
    keep::<L1<Q<U>, u8>>();
    keep::<L1<Q<U>, W<2>>>();
    keep::<L1<Q<U>, ()>>();
    keep::<R<S3<W<3>, W<21>, L1<Q<W<4>>, u64>>>>();
}
