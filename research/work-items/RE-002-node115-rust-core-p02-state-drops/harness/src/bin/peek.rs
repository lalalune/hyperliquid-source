#![allow(dead_code, unused_imports)]
#[path = "../common.rs"]
mod common;
use common::*;

fn main() {
    into::<u64, X<13, 2>>(); into::<u64, X<11, 3>>();
    pk::<(W<3>, F<X<27, 1>>)>(); keep::<F<X<27, 1>>>();
    pk::<(W<3>, L1<Q<u64>, W<11>>)>();
    pk::<(W<3>, L1<Q<W<4>>, u64>, W<3>)>();
    pk::<(W<4>, Prop)>();
    pk::<(u64, S3<Str, L1<W<4>, u64>, u64>)>();
    pk::<(W<4>, S2<Vec<H>, X<44, 6>>)>();
    pk::<(u64, S4<Str, Vec<Str>, Option<Str>, u64>)>(); keep::<S4<Str, Vec<Str>, Option<Str>, u64>>();
    keep::<T3<(W<2>, Vec<S2<W<2>, X<39, 4>>>)>>();
    keep::<T3<(W<3>, Vec<S2<W<2>, X<42, 5>>>)>>();
    keep::<T3<L1<Q<U>, u64>>>();
    keep::<Option<(W<2>, Option<Vec<S2<W<2>, X<39, 4>>>>)>>();
    keep::<Option<(W<3>, Option<Vec<S2<W<2>, X<42, 5>>>>)>>();
}
