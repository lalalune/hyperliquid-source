//! Collectors over a consuming ring iterator (three row types, from `BTreeMap::from_iter`).
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;

pub enum Hybrid<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
/// 64 bytes behind a u64 key.
#[repr(C)]
pub struct Oracle(u64, Hybrid<u64, String>, [u64; 3]);
/// 88 bytes behind a u64 key.
#[repr(C)]
pub struct Stakes(Option<u64>, [u64; 5], Hybrid<[u64; 6], (u64, u64)>);

macro_rules! ring {
    ($m:ident $k:ty, $v:ty) => {
        pub mod $m {
            use super::*;
            pub type Row = ($k, $v);
            #[inline(never)]
            pub fn promote(d: VecDeque<Row>) -> BTreeMap<$k, $v> {
                d.into_iter().collect()
            }
            #[cfg(q2)]
            #[inline(never)]
            pub fn discard(d: VecDeque<Row>) {
                drop(d)
            }
            #[cfg(q4)]
            #[inline(never)]
            pub fn walk(d: VecDeque<Row>, n: u64) -> u64 {
                let mut s = 0;
                for r in d {
                    s ^= &r as *const _ as u64;
                    if s == n {
                        break;
                    }
                }
                s
            }
            #[cfg(q5)]
            #[inline(never)]
            pub fn rows(d: VecDeque<Row>) -> Vec<Row> {
                d.into_iter().collect()
            }
            #[cfg(q7)]
            #[inline(never)]
            pub fn extend(v: &mut Vec<Row>, d: VecDeque<Row>) {
                v.extend(d)
            }
            #[inline(never)]
            pub fn keep() {
                b(promote as *const ());
                #[cfg(q2)]
                b(discard as *const ());
                #[cfg(q3)]
                b(std::ptr::drop_in_place::<std::collections::vec_deque::IntoIter<Row>> as *const ());
                #[cfg(q4)]
                b(walk as *const ());
                #[cfg(q5)]
                b(rows as *const ());
                #[cfg(q6)]
                b(std::ptr::drop_in_place::<VecDeque<Row>> as *const ());
                #[cfg(q7)]
                b(extend as *const ());
            }
        }
    };
}
ring!(named String, [u64; 4]);
ring!(oracle u64, Oracle);
ring!(stakes u64, Stakes);
