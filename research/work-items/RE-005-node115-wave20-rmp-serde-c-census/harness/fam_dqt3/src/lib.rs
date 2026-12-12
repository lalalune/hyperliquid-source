#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Family E driver: `DqMap<K, V>` reached from the top-level `to_vec` serializer
//! (writer `&mut Vec<u8>`), with an inlinable record/scalar key and an opaque
//! out-of-line value -> `collect_seq` with the pair `serialize_tuple` inlined.

use hl_node115_w20c_lib::*;
use std::collections::{BTreeMap, VecDeque};

macro_rules! dqt {
    ($K:ty, $V:ty) => {{
        let f: Flat2<DqMap<$K, $V>> = core::hint::black_box(Flat2 {
            a: DqMap::Deque(VecDeque::new()),
            b: DqMap::Tree(BTreeMap::new()),
            inner: FlatInner::default(),
        });
        ser_all(&f);
    }};
}

macro_rules! dqp {
    ($K:ty, $V:ty) => {{
        let f: Plain2<DqMap<$K, $V>> = core::hint::black_box(Plain2 {
            a: DqMap::Deque(VecDeque::new()),
            b: DqMap::Tree(BTreeMap::new()),
        });
        ser_all(&f);
    }};
}

#[inline(never)]
pub fn exercise() {
    dqt!(u64, Ra4);
    dqt!(u64, Ra3);
    dqt!(u64, Ra11);
    dqt!(u64, Ra6);
    dqt!(u64, R11);
    dqt!(u64, R6);
    dqt!(u64, R25);
    dqt!(u64, R27);
    dqt!(R3, R3);
    dqt!(R3, R2);
    dqt!([u64; 3], R3);
    dqt!([u64; 3], R2);
    dqt!(W3, R3);
    dqt!(W3, R2);
    dqt!(R4, R8);
    dqt!([u64; 4], R8);
}
