#![allow(dead_code, unused_imports)]
#[path = "../common.rs"]
mod common;
use common::*;

fn main() {
    next::<Q<U>, u64>(); next::<Q<u64>, u64>(); next::<Q<U>, ()>(); next::<Q<U>, W<9>>(); next::<Q<u64>, W<2>>(); next::<Q<u64>, W<3>>();
    next::<Q<u64>, W<6>>(); next::<Q<W<4>>, u64>(); next::<Q<W<3>>, W<5>>(); next::<Q<u64>, W<11>>(); next::<Q<u32>, ()>(); next::<Q<u64>, u8>(); next::<Q<u32>, W<4>>();
    next::<Q<u64>, S2<Option<Vec<W<3>>>, u64>>();
    into::<W<6>, Pair>(); into::<W<4>, Pair>(); into::<S2<Bytes, u64>, Cb>();
    snext::<Q<U>>(); snext::<Q<u32>>();
    keep::<Ac2>();
    keep::<Tri>();
    keep::<Two>();
    keep::<L1<Q<u64>, u8>>();
    keep::<L1<Q<u32>, W<4>>>();
    keep::<S2<L1<Q<u64>, W<3>>, L1<u64, [u32; 3]>>>();
    keep::<S2<L1<Q<u64>, W<3>>, L1<(), ()>>>();
    keep::<S5<L1<W<2>, S2<L1<U, W<3>>, W<3>>>, L1<Q<u64>, W<3>>, L1<Q<u64>, W<6>>, W<3>, L1<u64, W<5>>>>();
    keep::<F<Ab<Ea, Ea>>>();
    keep::<F2>();
    keep::<S2<X<28, 20>, Option<Vec<Log>>>>();
    keep::<S2<BTreeSet<Q<U>>, BTreeSet<Q<u32>>>>();
    keep::<Vec<S2<L96, W<24>>>>();
    keep::<S4<Vec<S2<Option<Str>, Option<Str>>>, L1<Str, Str>, Option<Str>, Option<Str>>>();
    keep::<Vec<(W<4>, Prop)>>();
    keep::<Vec<S2<Str, In>>>();
    keep::<Vec<S2<u64, In>>>();
    keep::<In>();
    keep::<Vec<S6<u64, Vec<W<2>>, Vec<W<2>>, Vec<W<2>>, u64, Vec<Str>>>>();
    keep::<S2<W<8>, L70>>();
    keep::<S2<W<7>, L70>>();
    keep::<OO<(u64, S3<Option<u64>, W<5>, L70>)>>();
    keep::<OO<(u64, L1<W<4>, Pair>)>>();
    keep::<Pair>();
    keep::<Qr>();
    keep::<OO<(W<4>, S2<Vec<H>, Qr>)>>();
    keep::<OO<(W<3>, L58)>>();
    keep::<Option<Box<S4<W<2>, W<22>, Option<BTreeMap<Q<W<4>>, u64>>, W<10>>>>>();
    keep::<S2<W<2>, Vec<S2<W<2>, X<39, 4>>>>>();
    vdrop::<S6<u64, Vec<W<2>>, Vec<W<2>>, Vec<W<2>>, u64, Vec<Str>>>();
}
