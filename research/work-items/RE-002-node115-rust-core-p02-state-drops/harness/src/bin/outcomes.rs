#![allow(dead_code, unused_imports)]
#[path = "../common.rs"]
mod common;
use common::*;

fn main() {
    json(&std::env::args().next().unwrap_or_default());
    keep::<R<E1<8, 2>>>();
    keep::<R<E1<4, 2>>>();
    keep::<R<S2<u64, E1<4, 2>>>>();
    keep::<R<Vec<S2<E1<8, 2>, W<16>>>>>();
    keep::<R<Vec<Option<S2<E1<8, 2>, W<16>>>>>>();
    keep::<R<Vec<X<43, 11>>>>();
    keep::<R<Vec<X<162, 12>>>>();
    keep::<R<Vec<X<64, 13>>>>();
    keep::<R<S2<W<2>, Vec<S2<W<2>, X<39, 4>>>>>>();
    keep::<R<Vec<S2<W<2>, X<42, 5>>>>>();
    keep::<R<S5<W<4>, Bytes, W<5>, Vec<S2<Vec<H>, W<3>>>, u64>>>();
    keep::<R<S3<Option<u64>, W<6>, Bytes>>>();
    keep::<R<S4<W<4>, Option<Str>, Str, L1<U, W<2>>>>>();
    keep::<R<S3<u64, Option<Str>, L1<W<4>, u64>>>>();
    keep::<R<S6<u64, Option<Str>, u64, Str, u64, S3<Str, Str, u64>>>>();
    keep::<R<S6<u64, Option<Str>, Str, u64, Str, Str>>>();
    keep::<R<L1<U, X<3, 14>>>>();
    keep::<R<L1<u64, X<18, 15>>>>();
    keep::<R<VecDeque<X<24, 16>>>>();
    keep::<R<L1<H, [u8; 9]>>>();
    keep::<R<S2<Option<Str>, Vec<W<3>>>>>();
    keep::<R<S3<(u32, u32), u64, Option<Vec<u64>>>>>();
    keep::<R<S2<W<2>, Vec<W<12>>>>>();
    keep::<R<S2<W<2>, Option<Vec<W<12>>>>>>();
    keep::<R<S2<u64, X<6, 17>>>>();
    keep::<R<(u8, W<5>, Option<Bytes>)>>();
}
