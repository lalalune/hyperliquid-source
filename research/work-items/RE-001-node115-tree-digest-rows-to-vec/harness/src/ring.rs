//! Collectors over a consuming ring iterator (two row types, from `BTreeMap::from_iter`).
use bytes::Bytes;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;

pub enum Hybrid<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
/// 88 bytes behind a u64 key. The boxed objects only say that the cleanup may unwind.
#[repr(C)]
pub struct Stakes(Option<u64>, [u64; 5], Hybrid<[u64; 6], Box<dyn std::fmt::Debug>>);

/// 40 bytes: call input and gas limit.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[repr(C)]
pub struct Input(Bytes, u64);
/// 48 bytes: gas and output, or an error without cleanup.
#[repr(u64)]
pub enum Reply {
    Done(u64, Bytes),
    Failed([u64; 5]),
}

macro_rules! ring {
    ($m:ident $k:ty, $v:ty) => {
        pub mod $m {
            use super::*;
            pub type Row = ($k, $v);
            #[inline(never)]
            pub fn promote(d: VecDeque<Row>) -> BTreeMap<$k, $v> {
                d.into_iter().collect()
            }
            #[inline(never)]
            pub fn keep() {
                b(promote as *const ());
                #[cfg(q6)]
                b(std::ptr::drop_in_place::<VecDeque<Row>> as *const ());
            }
        }
    };
}
ring!(call Input, Reply);
ring!(stakes u64, Stakes);
