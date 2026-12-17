#![allow(dead_code, unused_imports)]
#[path = "../common.rs"]
mod common;
use common::*;

fn main() {
    json(&std::env::args().next().unwrap_or_default());
    next::<Q<U>, u64>(); next::<Q<u64>, u64>(); next::<Q<U>, ()>(); next::<Q<U>, W<9>>(); next::<Q<u64>, W<2>>(); next::<Q<u64>, W<3>>();
    next::<Q<u64>, W<6>>(); next::<Q<W<4>>, u64>(); next::<Q<W<3>>, W<5>>(); next::<Q<u64>, W<11>>(); next::<Q<u32>, ()>(); next::<Q<u64>, u8>(); next::<Q<u32>, W<4>>();
    next::<Q<u64>, S2<Option<Vec<W<3>>>, u64>>();
    into::<W<4>, Pair>(); into::<W<7>, Row>();
    keep::<R<L1<W<7>, Row>>>();
    keep::<R<(u64, L1<W<4>, Pair>)>>();
    keep::<R<L1<W<4>, Pair>>>();
    keep::<R<L1<Q<u64>, S2<Option<Vec<W<3>>>, u64>>>>();
    keep::<R<L1<Q<W<3>>, W<5>>>>();
    keep::<R<L1<Q<u64>, W<6>>>>();
    keep::<R<S2<W<3>, L1<Q<u64>, u64>>>>();
    keep::<R<VecDeque<S2<W<2>, Vec<W<12>>>>>>();
    keep::<R<VecDeque<S3<W<5>, Option<Bytes>, W<15>>>>>();
    keep::<R<Im<U, Vec<S2<Str, W<5>>>>>>();
    keep::<R<Im<H, Vec<u64>>>>();
    keep::<R<Im<u64, S4<W<16>, L1<U, u64>, L1<u64, W<6>>, W<6>>>>>();
    keep::<R<Im<u64, S2<Str, X<10, 22>>>>>();
    keep::<R<S2<Str, Vec<W<3>>>>>();
    keep::<R<S3<C6, u64, Option<Vec<u64>>>>>();
    keep::<R<S4<W<4>, Str, Str, L1<U, W<2>>>>>();
    keep::<R<S3<u64, Str, L1<W<4>, u64>>>>();
    keep::<R<S6<u64, Str, u64, Str, u64, S2<Str, Str>>>>();
    keep::<R<S2<u64, S3<Str, Str, X<3, 23>>>>>();
    keep::<R<L1<H, [u8; 9]>>>();
    keep::<R<S4<Option<u64>, W<22>, Option<BTreeMap<Q<W<4>>, u64>>, W<10>>>>();
    keep::<R<Vec<T3<S2<E1<8, 2>, W<16>>>>>>();
    keep::<R<L1<Str, X<14, 24>>>>();
}
