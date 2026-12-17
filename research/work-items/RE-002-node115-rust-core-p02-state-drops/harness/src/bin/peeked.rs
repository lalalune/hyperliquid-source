#![allow(dead_code, unused_imports)]
#[path = "../common.rs"]
mod common;
use common::*;

fn main() {
    next::<Q<U>, u64>(); next::<Q<u64>, u64>(); next::<Q<U>, ()>(); next::<Q<U>, W<9>>(); next::<Q<u64>, W<2>>(); next::<Q<u64>, W<3>>();
    next::<Q<u64>, W<6>>(); next::<Q<W<4>>, u64>(); next::<Q<W<3>>, W<5>>(); next::<Q<u64>, W<11>>(); next::<Q<u32>, ()>(); next::<Q<u64>, u8>(); next::<Q<u32>, W<4>>();
    next::<Q<u64>, S2<Option<Vec<W<3>>>, u64>>();
    into::<W<6>, Pair>(); into::<W<4>, Pair>(); into::<S2<Bytes, u64>, Cb>();
    keep::<F<Ab<Ea, Ea>>>();
    snext::<Q<U>>();
    keep::<Tri>();
    keep::<Two>();
    keep::<Qr>();
    keep::<Pair>();
    pk::<(W<3>, F<Ab<Ea, Ea>>)>();
    pk::<(u64, Tri)>();
    pk::<(u64, Two)>();
    pk::<(W<6>, Pair)>();
    pk::<(u64, S3<Option<u64>, W<5>, L70>)>();
    pk::<(W<4>, S2<Vec<H>, Qr>)>();
    pk::<(W<3>, L58)>();
    pk::<(W<2>, Vec<S2<W<2>, X<39, 4>>>)>();
    pk::<(W<3>, Vec<S2<W<2>, X<42, 5>>>)>();
    pk::<(W<3>, T3<S3<Str, Vec<S2<L1<u64, W<3>>, W<7>>>, u64>>)>();
    pk::<(W<3>, S2<Str, S2<L1<u64, X<3, 21>>, W<3>>>)>();
    pk::<(u64, In)>();
    pk::<(W<3>, L1<Q<W<4>>, u64>, W<3>)>();
    pk::<(W<3>, L1<Q<u64>, W<11>>)>();
    pk::<(W<2>, L1<U, W<3>>)>();
    pk::<(W<3>, L1<U, W<3>>)>();
}
