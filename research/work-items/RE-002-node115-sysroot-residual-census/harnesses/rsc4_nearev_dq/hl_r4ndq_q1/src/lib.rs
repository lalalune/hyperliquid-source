#![forbid(unsafe_code)]
//! nearev round 4: VecDeque<T>::insert_mut over rsc2_c_dq's repr(C) layout stand-ins holding a BTreeMap<K, V>,
//! with the BTreeMap drop instantiated (drop_in_place::<BTreeMap<K, V>> fn pointer) and the BTreeMap IntoIter next/next_back/drop pinned so dying_next stays out of line.
//! Std generics taken as function pointers only; no harness closure reaches a std generic.
use std::collections::{btree_map, BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::Arc;

pub mod standin {
    //! Layout stand-ins: repr(C) structs with no impls (field drops only).
    use std::collections::BTreeMap;
    #[repr(C)] pub struct B32<K, V> { pub a: [u64; 1], pub m: BTreeMap<K, V> }
    #[repr(C)] pub struct B48<K, V> { pub a: [u64; 3], pub m: BTreeMap<K, V> }
    #[repr(C)] pub struct B56<K, V> { pub a: [u64; 3], pub m: BTreeMap<K, V>, pub b: [u64; 1] }
    #[repr(C)] pub struct B96<K, V> { pub a: [u64; 5], pub m: BTreeMap<K, V>, pub b: [u64; 4] }
}
use standin::*;

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

#[inline(never)]
fn dm<K: 'static, V: 'static>() {
    black_box(core::ptr::drop_in_place::<BTreeMap<K, V>> as unsafe fn(*mut BTreeMap<K, V>));
}

#[inline(never)]
fn pin<K: 'static, V: 'static>() {
    black_box(<btree_map::IntoIter<K, V> as Iterator>::next as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(<btree_map::IntoIter<K, V> as DoubleEndedIterator>::next_back as fn(&mut btree_map::IntoIter<K, V>) -> Option<(K, V)>);
    black_box(core::ptr::drop_in_place::<btree_map::IntoIter<K, V>> as unsafe fn(*mut btree_map::IntoIter<K, V>));
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0usize;
    {
        black_box(VecDeque::<B96<([u8; 1],), [u64; 0]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B96<([u8; 1],), [u64; 0]>>, usize, B96<([u8; 1],), [u64; 0]>) -> &'a mut B96<([u8; 1],), [u64; 0]>);
        black_box(push::<B96<([u8; 1],), [u64; 0]>> as fn(&mut VecDeque<B96<([u8; 1],), [u64; 0]>>, B96<([u8; 1],), [u64; 0]>));
        dm::<([u8; 1],), [u64; 0]>();
        pin::<([u8; 1],), [u64; 0]>();
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<[u32; 3], u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<[u32; 3], u64>>, usize, B32<[u32; 3], u64>) -> &'a mut B32<[u32; 3], u64>);
        black_box(push::<B32<[u32; 3], u64>> as fn(&mut VecDeque<B32<[u32; 3], u64>>, B32<[u32; 3], u64>));
        dm::<[u32; 3], u64>();
        pin::<[u32; 3], u64>();
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B32<([u32; 3],), [u64; 1]>>::insert_mut as for<'a> fn(&'a mut VecDeque<B32<([u32; 3],), [u64; 1]>>, usize, B32<([u32; 3],), [u64; 1]>) -> &'a mut B32<([u32; 3],), [u64; 1]>);
        black_box(push::<B32<([u32; 3],), [u64; 1]>> as fn(&mut VecDeque<B32<([u32; 3],), [u64; 1]>>, B32<([u32; 3],), [u64; 1]>));
        dm::<([u32; 3],), [u64; 1]>();
        pin::<([u32; 3],), [u64; 1]>();
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B48<[u64; 2], ()>>::insert_mut as for<'a> fn(&'a mut VecDeque<B48<[u64; 2], ()>>, usize, B48<[u64; 2], ()>) -> &'a mut B48<[u64; 2], ()>);
        black_box(push::<B48<[u64; 2], ()>> as fn(&mut VecDeque<B48<[u64; 2], ()>>, B48<[u64; 2], ()>));
        dm::<[u64; 2], ()>();
        pin::<[u64; 2], ()>();
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B48<u64, ()>>::insert_mut as for<'a> fn(&'a mut VecDeque<B48<u64, ()>>, usize, B48<u64, ()>) -> &'a mut B48<u64, ()>);
        black_box(push::<B48<u64, ()>> as fn(&mut VecDeque<B48<u64, ()>>, B48<u64, ()>));
        dm::<u64, ()>();
        pin::<u64, ()>();
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<B56<[u32; 3], u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<B56<[u32; 3], u64>>, usize, B56<[u32; 3], u64>) -> &'a mut B56<[u32; 3], u64>);
        black_box(push::<B56<[u32; 3], u64>> as fn(&mut VecDeque<B56<[u32; 3], u64>>, B56<[u32; 3], u64>));
        dm::<[u32; 3], u64>();
        pin::<[u32; 3], u64>();
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(NonZeroU64, Arc<String>, Arc<Vec<u64>>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(NonZeroU64, Arc<String>, Arc<Vec<u64>>)>, usize, (NonZeroU64, Arc<String>, Arc<Vec<u64>>)) -> &'a mut (NonZeroU64, Arc<String>, Arc<Vec<u64>>));
        black_box(push::<(NonZeroU64, Arc<String>, Arc<Vec<u64>>)> as fn(&mut VecDeque<(NonZeroU64, Arc<String>, Arc<Vec<u64>>)>, (NonZeroU64, Arc<String>, Arc<Vec<u64>>)));
        acc ^= black_box(n);
    }
    acc
}
