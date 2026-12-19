// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::{
    Address, CValidator, L1Map, NoVoter, Signature, Time, Validator, ValueState,
};
use serde::de::{Deserialize, Deserializer, IgnoredAny};
use std::{collections::BTreeMap, hint::black_box};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn walk<K, V>(m: BTreeMap<K, V>) {
    for row in m {
        black_box(row);
    }
}
fn read<'a, T: Deserialize<'a>>(b: &'a [u8]) {
    let _ = black_box(rmp_serde::from_slice::<T>(b));
}
use empty::Rows;
fn main() {
    #[cfg(not(control_io))]
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    let b = black_box(&[] as &[u8]);
    let mut d = rmp_serde::Deserializer::from_read_ref(b);
    #[cfg(not(control))]
    let _ = black_box(empty::probe(b));
    let _ = black_box((&mut d).deserialize_seq(IgnoredAny));
    let _ = black_box((&mut d).deserialize_seq(Rows));
    read::<L1Map<(), ValueState<CValidator, CValidator, ()>>>(b);
    read::<L1Map<(), ValueState<Validator, (), Signature>>>(b);
    read::<L1Map<(), ValueState<Validator, NoVoter, Signature>>>(b);
    read::<L1Map<(), ValueState<Validator, NoVoter, ()>>>(b);
    read::<L1Map<(), ValueState<Validator, CValidator, Signature>>>(b);
    read::<L1Map<(), ValueState<Address, NoVoter, Time>>>(b);
    walk::<Validator, Signature>(black_box(Default::default()));
    walk::<(), Signature>(black_box(Default::default()));
    #[cfg(walk_second)]
    walk::<NoVoter, Signature>(black_box(Default::default()));
    walk::<CValidator, Signature>(black_box(Default::default()));
    walk::<NoVoter, Time>(black_box(Default::default()));
    #[cfg(walk_second)]
    walk::<NoVoter, ()>(black_box(Default::default()));
    walk::<Validator, ()>(black_box(Default::default()));
    walk::<Address, Time>(black_box(Default::default()));
    #[cfg(walk_second)]
    walk::<CValidator, ()>(black_box(Default::default()));
}
