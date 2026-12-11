#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Family D driver: `Vec<T>` fields of `#[serde(flatten)]` parents -> slice `collect_seq`.

use hl_node115_w20c_lib::*;
use std::collections::{BTreeMap, VecDeque};

/// Host structs live in their own module so their derived `Serialize` impls
/// (and the `#[inline]` `Vec<T>::serialize` copies) land in a different
/// codegen unit from the shared rmp-serde `collect_seq` instances.
mod hosts {
    use hl_node115_w20c_lib::FlatInner;
    use serde::Serialize;

    #[derive(Serialize)]
    pub struct HostV<T> {
        pub a: Vec<T>,
        pub b: Vec<T>,
        #[serde(flatten)]
        pub inner: FlatInner,
    }

    #[derive(Serialize)]
    pub struct PlainV<T> {
        pub a: Vec<T>,
        pub b: Vec<T>,
    }

    #[derive(Serialize)]
    pub struct NestV<T> {
        pub x: PlainV<T>,
        pub y: PlainV<T>,
        #[serde(flatten)]
        pub inner: FlatInner,
    }
}
use hosts::*;

macro_rules! vs {
    ($T:ty) => {{
        let f: HostV<$T> = core::hint::black_box(HostV { a: Vec::new(), b: Vec::new(), inner: FlatInner::default() });
        ser_all(&f);
        let p: PlainV<$T> = core::hint::black_box(PlainV { a: Vec::new(), b: Vec::new() });
        ser_all(&p);
        let n: NestV<$T> = core::hint::black_box(NestV {
            x: PlainV { a: Vec::new(), b: Vec::new() },
            y: PlainV { a: Vec::new(), b: Vec::new() },
            inner: FlatInner::default(),
        });
        ser_all(&n);
    }};
}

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

#[inline(never)]
pub fn exercise() {
    vs!(R2);
    vs!(R3);
    vs!(R4);
    vs!(R5);
    vs!(R7);
    vs!(R8);
    vs!(R9);
    vs!(R12);
    vs!(R16);
    vs!(R24);
    vs!(R34);
    vs!(R36);
    vs!(R38);
    vs!(R45);
    vs!(R96);
    vs!(R6);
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
}
