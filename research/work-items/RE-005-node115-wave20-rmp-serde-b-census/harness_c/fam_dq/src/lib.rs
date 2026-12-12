#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Family A driver: `DqMap<K, V>` (VecDeque-or-BTreeMap pair map) fields of `#[serde(flatten)]` parents -> `collect_seq` on the unknown-length compound serializer.

use hl_node115_w20c_lib::*;
use std::collections::{BTreeMap, VecDeque};

macro_rules! dq {
    ($K:ty, $V:ty) => {{
        let f: Nest2<DqMap<$K, $V>> = core::hint::black_box(Nest2 {
            p: Flat2 { a: DqMap::Deque(VecDeque::new()), b: DqMap::Tree(BTreeMap::new()), inner: FlatInner::default() },
            q: Flat2 { a: DqMap::Deque(VecDeque::new()), b: DqMap::Tree(BTreeMap::new()), inner: FlatInner::default() },
            inner: FlatInner::default(),
        });
        ser_all(&f);
    }};
}

macro_rules! nv {
    ($T:ty) => {{
        let a: (NewA<$T>, NewB<$T>) = core::hint::black_box((NewA(Vec::new()), NewB(Vec::new())));
        ser_all(&a);
        let f: Flat2<(NewA<$T>, NewB<$T>)> = core::hint::black_box(Flat2 {
            a: (NewA(Vec::new()), NewB(Vec::new())),
            b: (NewA(Vec::new()), NewB(Vec::new())),
            inner: FlatInner::default(),
        });
        ser_all(&f);
    }};
}

#[inline(never)]
pub fn exercise() {
    dq!(W3, W1);
    dq!(W1, W1);
    dq!(W3, W3);
    dq!(W4, W8);
    dq!(W1, W6);
    dq!(Z, W8);
    dq!(W1, W3);
    dq!(W3, W4);
    dq!(W3, W2);
    dq!(H20, H12);
    dq!(W1, W25);
    dq!(W1, W16);
    dq!(W1, W27);
    dq!(W1, W4);
    dq!(W1, W8);
    dq!(W3, W6);
    dq!(W4, W9);
    dq!(W1, W2);
    dq!(W1, W11);
    dq!(W3, W9);
    dq!(W1, W13);
    dq!(W3, W11);
    dq!(W30, W8);
    dq!(Z, W5);
    dq!(W2, W4);
    dq!(W2, W5);
    dq!(B20, Z);
    dq!(W2, W7);
    dq!(W2, W1);
    dq!(W1, W14);
    dq!(W5, W6);
    dq!(B20, U16);
    dq!(S10, U16);
    dq!(B32, U8);
    dq!(B32, Z);
    dq!(B20, U8);
    nv!(R2);
    nv!(R6);
    nv!(R9);
    nv!(R10);
    nv!(R19);
    nv!(R36);
    nv!(R43);
    nv!(R64);
    nv!(R162);
    nv!(Q5);
    nv!(P11);
    nv!(R7);
}
