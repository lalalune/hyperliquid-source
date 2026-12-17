#![forbid(unsafe_code)]
#![allow(dead_code)]
//! nearev round 4 (vq): VecDeque::insert_mut over a 40-byte element whose first 32 bytes are plain data and
//! whose only owned field is an Arc<String> at offset 0x20 (layout read from #115 0x57eac90's landing pad:
//! lock dec [elem+0x20], Arc::drop_slow over a 0x28-byte ArcInner<String-like>). Std tuples only; std
//! generics are taken as function pointers.
use std::collections::VecDeque;
use std::hint::black_box;
use std::sync::Arc;

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

type E1 = ([u64; 4], Arc<String>);
type E2 = ([u64; 4], Arc<Vec<u8>>);

#[inline(never)]
pub fn run_all(n: usize) -> usize {
    let mut acc = n;
    {
        black_box(VecDeque::<E1>::insert_mut as for<'a> fn(&'a mut VecDeque<E1>, usize, E1) -> &'a mut E1);
        black_box(push::<E1> as fn(&mut VecDeque<E1>, E1));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<E2>::insert_mut as for<'a> fn(&'a mut VecDeque<E2>, usize, E2) -> &'a mut E2);
        black_box(VecDeque::<E2>::insert as fn(&mut VecDeque<E2>, usize, E2));
        acc ^= black_box(n);
    }
    acc
}
