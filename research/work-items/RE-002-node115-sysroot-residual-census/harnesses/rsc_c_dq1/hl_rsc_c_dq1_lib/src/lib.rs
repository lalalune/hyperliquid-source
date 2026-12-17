#![forbid(unsafe_code)]
//! Partition C (sort and deque): `VecDeque::insert` / `VecDeque::insert_mut` over std element types.
//!
//! The std functions themselves are taken as function pointers (no harness generic in between);
//! `push` only makes `VecDeque::grow` referenced from this crate's own CGU as well.

use std::collections::VecDeque;
use std::hint::black_box;

#[inline(never)]
pub fn push<T>(d: &mut VecDeque<T>, v: T) {
    d.push_back(v);
}

pub fn run_all(n: usize) -> usize {
    let mut acc = 0usize;
    {
        black_box(VecDeque::<u8>::insert as fn(&mut VecDeque<u8>, usize, u8));
        black_box(VecDeque::<u8>::insert_mut as for<'a> fn(&'a mut VecDeque<u8>, usize, u8) -> &'a mut u8);
        black_box(push::<u8> as fn(&mut VecDeque<u8>, u8));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<u16>::insert as fn(&mut VecDeque<u16>, usize, u16));
        black_box(VecDeque::<u16>::insert_mut as for<'a> fn(&'a mut VecDeque<u16>, usize, u16) -> &'a mut u16);
        black_box(push::<u16> as fn(&mut VecDeque<u16>, u16));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<u32>::insert as fn(&mut VecDeque<u32>, usize, u32));
        black_box(VecDeque::<u32>::insert_mut as for<'a> fn(&'a mut VecDeque<u32>, usize, u32) -> &'a mut u32);
        black_box(push::<u32> as fn(&mut VecDeque<u32>, u32));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<u64>::insert as fn(&mut VecDeque<u64>, usize, u64));
        black_box(VecDeque::<u64>::insert_mut as for<'a> fn(&'a mut VecDeque<u64>, usize, u64) -> &'a mut u64);
        black_box(push::<u64> as fn(&mut VecDeque<u64>, u64));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<u128>::insert as fn(&mut VecDeque<u128>, usize, u128));
        black_box(VecDeque::<u128>::insert_mut as for<'a> fn(&'a mut VecDeque<u128>, usize, u128) -> &'a mut u128);
        black_box(push::<u128> as fn(&mut VecDeque<u128>, u128));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<i8>::insert as fn(&mut VecDeque<i8>, usize, i8));
        black_box(VecDeque::<i8>::insert_mut as for<'a> fn(&'a mut VecDeque<i8>, usize, i8) -> &'a mut i8);
        black_box(push::<i8> as fn(&mut VecDeque<i8>, i8));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<i16>::insert as fn(&mut VecDeque<i16>, usize, i16));
        black_box(VecDeque::<i16>::insert_mut as for<'a> fn(&'a mut VecDeque<i16>, usize, i16) -> &'a mut i16);
        black_box(push::<i16> as fn(&mut VecDeque<i16>, i16));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<i32>::insert as fn(&mut VecDeque<i32>, usize, i32));
        black_box(VecDeque::<i32>::insert_mut as for<'a> fn(&'a mut VecDeque<i32>, usize, i32) -> &'a mut i32);
        black_box(push::<i32> as fn(&mut VecDeque<i32>, i32));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<i64>::insert as fn(&mut VecDeque<i64>, usize, i64));
        black_box(VecDeque::<i64>::insert_mut as for<'a> fn(&'a mut VecDeque<i64>, usize, i64) -> &'a mut i64);
        black_box(push::<i64> as fn(&mut VecDeque<i64>, i64));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<i128>::insert as fn(&mut VecDeque<i128>, usize, i128));
        black_box(VecDeque::<i128>::insert_mut as for<'a> fn(&'a mut VecDeque<i128>, usize, i128) -> &'a mut i128);
        black_box(push::<i128> as fn(&mut VecDeque<i128>, i128));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<f32>::insert as fn(&mut VecDeque<f32>, usize, f32));
        black_box(VecDeque::<f32>::insert_mut as for<'a> fn(&'a mut VecDeque<f32>, usize, f32) -> &'a mut f32);
        black_box(push::<f32> as fn(&mut VecDeque<f32>, f32));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<f64>::insert as fn(&mut VecDeque<f64>, usize, f64));
        black_box(VecDeque::<f64>::insert_mut as for<'a> fn(&'a mut VecDeque<f64>, usize, f64) -> &'a mut f64);
        black_box(push::<f64> as fn(&mut VecDeque<f64>, f64));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<bool>::insert as fn(&mut VecDeque<bool>, usize, bool));
        black_box(VecDeque::<bool>::insert_mut as for<'a> fn(&'a mut VecDeque<bool>, usize, bool) -> &'a mut bool);
        black_box(push::<bool> as fn(&mut VecDeque<bool>, bool));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<char>::insert as fn(&mut VecDeque<char>, usize, char));
        black_box(VecDeque::<char>::insert_mut as for<'a> fn(&'a mut VecDeque<char>, usize, char) -> &'a mut char);
        black_box(push::<char> as fn(&mut VecDeque<char>, char));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<usize>::insert as fn(&mut VecDeque<usize>, usize, usize));
        black_box(VecDeque::<usize>::insert_mut as for<'a> fn(&'a mut VecDeque<usize>, usize, usize) -> &'a mut usize);
        black_box(push::<usize> as fn(&mut VecDeque<usize>, usize));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<()>::insert as fn(&mut VecDeque<()>, usize, ()));
        black_box(VecDeque::<()>::insert_mut as for<'a> fn(&'a mut VecDeque<()>, usize, ()) -> &'a mut ());
        black_box(push::<()> as fn(&mut VecDeque<()>, ()));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, u8)>::insert as fn(&mut VecDeque<(u8, u8)>, usize, (u8, u8)));
        black_box(VecDeque::<(u8, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, u8)>, usize, (u8, u8)) -> &'a mut (u8, u8));
        black_box(push::<(u8, u8)> as fn(&mut VecDeque<(u8, u8)>, (u8, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, u16)>::insert as fn(&mut VecDeque<(u8, u16)>, usize, (u8, u16)));
        black_box(VecDeque::<(u8, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, u16)>, usize, (u8, u16)) -> &'a mut (u8, u16));
        black_box(push::<(u8, u16)> as fn(&mut VecDeque<(u8, u16)>, (u8, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, u32)>::insert as fn(&mut VecDeque<(u8, u32)>, usize, (u8, u32)));
        black_box(VecDeque::<(u8, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, u32)>, usize, (u8, u32)) -> &'a mut (u8, u32));
        black_box(push::<(u8, u32)> as fn(&mut VecDeque<(u8, u32)>, (u8, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, u64)>::insert as fn(&mut VecDeque<(u8, u64)>, usize, (u8, u64)));
        black_box(VecDeque::<(u8, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, u64)>, usize, (u8, u64)) -> &'a mut (u8, u64));
        black_box(push::<(u8, u64)> as fn(&mut VecDeque<(u8, u64)>, (u8, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, f32)>::insert as fn(&mut VecDeque<(u8, f32)>, usize, (u8, f32)));
        black_box(VecDeque::<(u8, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, f32)>, usize, (u8, f32)) -> &'a mut (u8, f32));
        black_box(push::<(u8, f32)> as fn(&mut VecDeque<(u8, f32)>, (u8, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, f64)>::insert as fn(&mut VecDeque<(u8, f64)>, usize, (u8, f64)));
        black_box(VecDeque::<(u8, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, f64)>, usize, (u8, f64)) -> &'a mut (u8, f64));
        black_box(push::<(u8, f64)> as fn(&mut VecDeque<(u8, f64)>, (u8, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, bool)>::insert as fn(&mut VecDeque<(u8, bool)>, usize, (u8, bool)));
        black_box(VecDeque::<(u8, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, bool)>, usize, (u8, bool)) -> &'a mut (u8, bool));
        black_box(push::<(u8, bool)> as fn(&mut VecDeque<(u8, bool)>, (u8, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, char)>::insert as fn(&mut VecDeque<(u8, char)>, usize, (u8, char)));
        black_box(VecDeque::<(u8, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, char)>, usize, (u8, char)) -> &'a mut (u8, char));
        black_box(push::<(u8, char)> as fn(&mut VecDeque<(u8, char)>, (u8, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, i32)>::insert as fn(&mut VecDeque<(u8, i32)>, usize, (u8, i32)));
        black_box(VecDeque::<(u8, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, i32)>, usize, (u8, i32)) -> &'a mut (u8, i32));
        black_box(push::<(u8, i32)> as fn(&mut VecDeque<(u8, i32)>, (u8, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, i64)>::insert as fn(&mut VecDeque<(u8, i64)>, usize, (u8, i64)));
        black_box(VecDeque::<(u8, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, i64)>, usize, (u8, i64)) -> &'a mut (u8, i64));
        black_box(push::<(u8, i64)> as fn(&mut VecDeque<(u8, i64)>, (u8, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, u8)>::insert as fn(&mut VecDeque<(u16, u8)>, usize, (u16, u8)));
        black_box(VecDeque::<(u16, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, u8)>, usize, (u16, u8)) -> &'a mut (u16, u8));
        black_box(push::<(u16, u8)> as fn(&mut VecDeque<(u16, u8)>, (u16, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, u16)>::insert as fn(&mut VecDeque<(u16, u16)>, usize, (u16, u16)));
        black_box(VecDeque::<(u16, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, u16)>, usize, (u16, u16)) -> &'a mut (u16, u16));
        black_box(push::<(u16, u16)> as fn(&mut VecDeque<(u16, u16)>, (u16, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, u32)>::insert as fn(&mut VecDeque<(u16, u32)>, usize, (u16, u32)));
        black_box(VecDeque::<(u16, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, u32)>, usize, (u16, u32)) -> &'a mut (u16, u32));
        black_box(push::<(u16, u32)> as fn(&mut VecDeque<(u16, u32)>, (u16, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, u64)>::insert as fn(&mut VecDeque<(u16, u64)>, usize, (u16, u64)));
        black_box(VecDeque::<(u16, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, u64)>, usize, (u16, u64)) -> &'a mut (u16, u64));
        black_box(push::<(u16, u64)> as fn(&mut VecDeque<(u16, u64)>, (u16, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, f32)>::insert as fn(&mut VecDeque<(u16, f32)>, usize, (u16, f32)));
        black_box(VecDeque::<(u16, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, f32)>, usize, (u16, f32)) -> &'a mut (u16, f32));
        black_box(push::<(u16, f32)> as fn(&mut VecDeque<(u16, f32)>, (u16, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, f64)>::insert as fn(&mut VecDeque<(u16, f64)>, usize, (u16, f64)));
        black_box(VecDeque::<(u16, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, f64)>, usize, (u16, f64)) -> &'a mut (u16, f64));
        black_box(push::<(u16, f64)> as fn(&mut VecDeque<(u16, f64)>, (u16, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, bool)>::insert as fn(&mut VecDeque<(u16, bool)>, usize, (u16, bool)));
        black_box(VecDeque::<(u16, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, bool)>, usize, (u16, bool)) -> &'a mut (u16, bool));
        black_box(push::<(u16, bool)> as fn(&mut VecDeque<(u16, bool)>, (u16, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, char)>::insert as fn(&mut VecDeque<(u16, char)>, usize, (u16, char)));
        black_box(VecDeque::<(u16, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, char)>, usize, (u16, char)) -> &'a mut (u16, char));
        black_box(push::<(u16, char)> as fn(&mut VecDeque<(u16, char)>, (u16, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, i32)>::insert as fn(&mut VecDeque<(u16, i32)>, usize, (u16, i32)));
        black_box(VecDeque::<(u16, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, i32)>, usize, (u16, i32)) -> &'a mut (u16, i32));
        black_box(push::<(u16, i32)> as fn(&mut VecDeque<(u16, i32)>, (u16, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, i64)>::insert as fn(&mut VecDeque<(u16, i64)>, usize, (u16, i64)));
        black_box(VecDeque::<(u16, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, i64)>, usize, (u16, i64)) -> &'a mut (u16, i64));
        black_box(push::<(u16, i64)> as fn(&mut VecDeque<(u16, i64)>, (u16, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u8)>::insert as fn(&mut VecDeque<(u32, u8)>, usize, (u32, u8)));
        black_box(VecDeque::<(u32, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u8)>, usize, (u32, u8)) -> &'a mut (u32, u8));
        black_box(push::<(u32, u8)> as fn(&mut VecDeque<(u32, u8)>, (u32, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u16)>::insert as fn(&mut VecDeque<(u32, u16)>, usize, (u32, u16)));
        black_box(VecDeque::<(u32, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u16)>, usize, (u32, u16)) -> &'a mut (u32, u16));
        black_box(push::<(u32, u16)> as fn(&mut VecDeque<(u32, u16)>, (u32, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u32)>::insert as fn(&mut VecDeque<(u32, u32)>, usize, (u32, u32)));
        black_box(VecDeque::<(u32, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u32)>, usize, (u32, u32)) -> &'a mut (u32, u32));
        black_box(push::<(u32, u32)> as fn(&mut VecDeque<(u32, u32)>, (u32, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u64)>::insert as fn(&mut VecDeque<(u32, u64)>, usize, (u32, u64)));
        black_box(VecDeque::<(u32, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u64)>, usize, (u32, u64)) -> &'a mut (u32, u64));
        black_box(push::<(u32, u64)> as fn(&mut VecDeque<(u32, u64)>, (u32, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, f32)>::insert as fn(&mut VecDeque<(u32, f32)>, usize, (u32, f32)));
        black_box(VecDeque::<(u32, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, f32)>, usize, (u32, f32)) -> &'a mut (u32, f32));
        black_box(push::<(u32, f32)> as fn(&mut VecDeque<(u32, f32)>, (u32, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, f64)>::insert as fn(&mut VecDeque<(u32, f64)>, usize, (u32, f64)));
        black_box(VecDeque::<(u32, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, f64)>, usize, (u32, f64)) -> &'a mut (u32, f64));
        black_box(push::<(u32, f64)> as fn(&mut VecDeque<(u32, f64)>, (u32, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, bool)>::insert as fn(&mut VecDeque<(u32, bool)>, usize, (u32, bool)));
        black_box(VecDeque::<(u32, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, bool)>, usize, (u32, bool)) -> &'a mut (u32, bool));
        black_box(push::<(u32, bool)> as fn(&mut VecDeque<(u32, bool)>, (u32, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, char)>::insert as fn(&mut VecDeque<(u32, char)>, usize, (u32, char)));
        black_box(VecDeque::<(u32, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, char)>, usize, (u32, char)) -> &'a mut (u32, char));
        black_box(push::<(u32, char)> as fn(&mut VecDeque<(u32, char)>, (u32, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, i32)>::insert as fn(&mut VecDeque<(u32, i32)>, usize, (u32, i32)));
        black_box(VecDeque::<(u32, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, i32)>, usize, (u32, i32)) -> &'a mut (u32, i32));
        black_box(push::<(u32, i32)> as fn(&mut VecDeque<(u32, i32)>, (u32, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, i64)>::insert as fn(&mut VecDeque<(u32, i64)>, usize, (u32, i64)));
        black_box(VecDeque::<(u32, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, i64)>, usize, (u32, i64)) -> &'a mut (u32, i64));
        black_box(push::<(u32, i64)> as fn(&mut VecDeque<(u32, i64)>, (u32, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u8)>::insert as fn(&mut VecDeque<(u64, u8)>, usize, (u64, u8)));
        black_box(VecDeque::<(u64, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u8)>, usize, (u64, u8)) -> &'a mut (u64, u8));
        black_box(push::<(u64, u8)> as fn(&mut VecDeque<(u64, u8)>, (u64, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u16)>::insert as fn(&mut VecDeque<(u64, u16)>, usize, (u64, u16)));
        black_box(VecDeque::<(u64, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u16)>, usize, (u64, u16)) -> &'a mut (u64, u16));
        black_box(push::<(u64, u16)> as fn(&mut VecDeque<(u64, u16)>, (u64, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u32)>::insert as fn(&mut VecDeque<(u64, u32)>, usize, (u64, u32)));
        black_box(VecDeque::<(u64, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u32)>, usize, (u64, u32)) -> &'a mut (u64, u32));
        black_box(push::<(u64, u32)> as fn(&mut VecDeque<(u64, u32)>, (u64, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u64)>::insert as fn(&mut VecDeque<(u64, u64)>, usize, (u64, u64)));
        black_box(VecDeque::<(u64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u64)>, usize, (u64, u64)) -> &'a mut (u64, u64));
        black_box(push::<(u64, u64)> as fn(&mut VecDeque<(u64, u64)>, (u64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, f32)>::insert as fn(&mut VecDeque<(u64, f32)>, usize, (u64, f32)));
        black_box(VecDeque::<(u64, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, f32)>, usize, (u64, f32)) -> &'a mut (u64, f32));
        black_box(push::<(u64, f32)> as fn(&mut VecDeque<(u64, f32)>, (u64, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, f64)>::insert as fn(&mut VecDeque<(u64, f64)>, usize, (u64, f64)));
        black_box(VecDeque::<(u64, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, f64)>, usize, (u64, f64)) -> &'a mut (u64, f64));
        black_box(push::<(u64, f64)> as fn(&mut VecDeque<(u64, f64)>, (u64, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, bool)>::insert as fn(&mut VecDeque<(u64, bool)>, usize, (u64, bool)));
        black_box(VecDeque::<(u64, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, bool)>, usize, (u64, bool)) -> &'a mut (u64, bool));
        black_box(push::<(u64, bool)> as fn(&mut VecDeque<(u64, bool)>, (u64, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, char)>::insert as fn(&mut VecDeque<(u64, char)>, usize, (u64, char)));
        black_box(VecDeque::<(u64, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, char)>, usize, (u64, char)) -> &'a mut (u64, char));
        black_box(push::<(u64, char)> as fn(&mut VecDeque<(u64, char)>, (u64, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, i32)>::insert as fn(&mut VecDeque<(u64, i32)>, usize, (u64, i32)));
        black_box(VecDeque::<(u64, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, i32)>, usize, (u64, i32)) -> &'a mut (u64, i32));
        black_box(push::<(u64, i32)> as fn(&mut VecDeque<(u64, i32)>, (u64, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, i64)>::insert as fn(&mut VecDeque<(u64, i64)>, usize, (u64, i64)));
        black_box(VecDeque::<(u64, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, i64)>, usize, (u64, i64)) -> &'a mut (u64, i64));
        black_box(push::<(u64, i64)> as fn(&mut VecDeque<(u64, i64)>, (u64, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, u8)>::insert as fn(&mut VecDeque<(f32, u8)>, usize, (f32, u8)));
        black_box(VecDeque::<(f32, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, u8)>, usize, (f32, u8)) -> &'a mut (f32, u8));
        black_box(push::<(f32, u8)> as fn(&mut VecDeque<(f32, u8)>, (f32, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, u16)>::insert as fn(&mut VecDeque<(f32, u16)>, usize, (f32, u16)));
        black_box(VecDeque::<(f32, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, u16)>, usize, (f32, u16)) -> &'a mut (f32, u16));
        black_box(push::<(f32, u16)> as fn(&mut VecDeque<(f32, u16)>, (f32, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, u32)>::insert as fn(&mut VecDeque<(f32, u32)>, usize, (f32, u32)));
        black_box(VecDeque::<(f32, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, u32)>, usize, (f32, u32)) -> &'a mut (f32, u32));
        black_box(push::<(f32, u32)> as fn(&mut VecDeque<(f32, u32)>, (f32, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, u64)>::insert as fn(&mut VecDeque<(f32, u64)>, usize, (f32, u64)));
        black_box(VecDeque::<(f32, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, u64)>, usize, (f32, u64)) -> &'a mut (f32, u64));
        black_box(push::<(f32, u64)> as fn(&mut VecDeque<(f32, u64)>, (f32, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, f32)>::insert as fn(&mut VecDeque<(f32, f32)>, usize, (f32, f32)));
        black_box(VecDeque::<(f32, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, f32)>, usize, (f32, f32)) -> &'a mut (f32, f32));
        black_box(push::<(f32, f32)> as fn(&mut VecDeque<(f32, f32)>, (f32, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, f64)>::insert as fn(&mut VecDeque<(f32, f64)>, usize, (f32, f64)));
        black_box(VecDeque::<(f32, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, f64)>, usize, (f32, f64)) -> &'a mut (f32, f64));
        black_box(push::<(f32, f64)> as fn(&mut VecDeque<(f32, f64)>, (f32, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, bool)>::insert as fn(&mut VecDeque<(f32, bool)>, usize, (f32, bool)));
        black_box(VecDeque::<(f32, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, bool)>, usize, (f32, bool)) -> &'a mut (f32, bool));
        black_box(push::<(f32, bool)> as fn(&mut VecDeque<(f32, bool)>, (f32, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, char)>::insert as fn(&mut VecDeque<(f32, char)>, usize, (f32, char)));
        black_box(VecDeque::<(f32, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, char)>, usize, (f32, char)) -> &'a mut (f32, char));
        black_box(push::<(f32, char)> as fn(&mut VecDeque<(f32, char)>, (f32, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, i32)>::insert as fn(&mut VecDeque<(f32, i32)>, usize, (f32, i32)));
        black_box(VecDeque::<(f32, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, i32)>, usize, (f32, i32)) -> &'a mut (f32, i32));
        black_box(push::<(f32, i32)> as fn(&mut VecDeque<(f32, i32)>, (f32, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f32, i64)>::insert as fn(&mut VecDeque<(f32, i64)>, usize, (f32, i64)));
        black_box(VecDeque::<(f32, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f32, i64)>, usize, (f32, i64)) -> &'a mut (f32, i64));
        black_box(push::<(f32, i64)> as fn(&mut VecDeque<(f32, i64)>, (f32, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, u8)>::insert as fn(&mut VecDeque<(f64, u8)>, usize, (f64, u8)));
        black_box(VecDeque::<(f64, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, u8)>, usize, (f64, u8)) -> &'a mut (f64, u8));
        black_box(push::<(f64, u8)> as fn(&mut VecDeque<(f64, u8)>, (f64, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, u16)>::insert as fn(&mut VecDeque<(f64, u16)>, usize, (f64, u16)));
        black_box(VecDeque::<(f64, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, u16)>, usize, (f64, u16)) -> &'a mut (f64, u16));
        black_box(push::<(f64, u16)> as fn(&mut VecDeque<(f64, u16)>, (f64, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, u32)>::insert as fn(&mut VecDeque<(f64, u32)>, usize, (f64, u32)));
        black_box(VecDeque::<(f64, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, u32)>, usize, (f64, u32)) -> &'a mut (f64, u32));
        black_box(push::<(f64, u32)> as fn(&mut VecDeque<(f64, u32)>, (f64, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, u64)>::insert as fn(&mut VecDeque<(f64, u64)>, usize, (f64, u64)));
        black_box(VecDeque::<(f64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, u64)>, usize, (f64, u64)) -> &'a mut (f64, u64));
        black_box(push::<(f64, u64)> as fn(&mut VecDeque<(f64, u64)>, (f64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, f32)>::insert as fn(&mut VecDeque<(f64, f32)>, usize, (f64, f32)));
        black_box(VecDeque::<(f64, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, f32)>, usize, (f64, f32)) -> &'a mut (f64, f32));
        black_box(push::<(f64, f32)> as fn(&mut VecDeque<(f64, f32)>, (f64, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, f64)>::insert as fn(&mut VecDeque<(f64, f64)>, usize, (f64, f64)));
        black_box(VecDeque::<(f64, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, f64)>, usize, (f64, f64)) -> &'a mut (f64, f64));
        black_box(push::<(f64, f64)> as fn(&mut VecDeque<(f64, f64)>, (f64, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, bool)>::insert as fn(&mut VecDeque<(f64, bool)>, usize, (f64, bool)));
        black_box(VecDeque::<(f64, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, bool)>, usize, (f64, bool)) -> &'a mut (f64, bool));
        black_box(push::<(f64, bool)> as fn(&mut VecDeque<(f64, bool)>, (f64, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, char)>::insert as fn(&mut VecDeque<(f64, char)>, usize, (f64, char)));
        black_box(VecDeque::<(f64, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, char)>, usize, (f64, char)) -> &'a mut (f64, char));
        black_box(push::<(f64, char)> as fn(&mut VecDeque<(f64, char)>, (f64, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, i32)>::insert as fn(&mut VecDeque<(f64, i32)>, usize, (f64, i32)));
        black_box(VecDeque::<(f64, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, i32)>, usize, (f64, i32)) -> &'a mut (f64, i32));
        black_box(push::<(f64, i32)> as fn(&mut VecDeque<(f64, i32)>, (f64, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, i64)>::insert as fn(&mut VecDeque<(f64, i64)>, usize, (f64, i64)));
        black_box(VecDeque::<(f64, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, i64)>, usize, (f64, i64)) -> &'a mut (f64, i64));
        black_box(push::<(f64, i64)> as fn(&mut VecDeque<(f64, i64)>, (f64, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, u8)>::insert as fn(&mut VecDeque<(bool, u8)>, usize, (bool, u8)));
        black_box(VecDeque::<(bool, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, u8)>, usize, (bool, u8)) -> &'a mut (bool, u8));
        black_box(push::<(bool, u8)> as fn(&mut VecDeque<(bool, u8)>, (bool, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, u16)>::insert as fn(&mut VecDeque<(bool, u16)>, usize, (bool, u16)));
        black_box(VecDeque::<(bool, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, u16)>, usize, (bool, u16)) -> &'a mut (bool, u16));
        black_box(push::<(bool, u16)> as fn(&mut VecDeque<(bool, u16)>, (bool, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, u32)>::insert as fn(&mut VecDeque<(bool, u32)>, usize, (bool, u32)));
        black_box(VecDeque::<(bool, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, u32)>, usize, (bool, u32)) -> &'a mut (bool, u32));
        black_box(push::<(bool, u32)> as fn(&mut VecDeque<(bool, u32)>, (bool, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, u64)>::insert as fn(&mut VecDeque<(bool, u64)>, usize, (bool, u64)));
        black_box(VecDeque::<(bool, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, u64)>, usize, (bool, u64)) -> &'a mut (bool, u64));
        black_box(push::<(bool, u64)> as fn(&mut VecDeque<(bool, u64)>, (bool, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, f32)>::insert as fn(&mut VecDeque<(bool, f32)>, usize, (bool, f32)));
        black_box(VecDeque::<(bool, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, f32)>, usize, (bool, f32)) -> &'a mut (bool, f32));
        black_box(push::<(bool, f32)> as fn(&mut VecDeque<(bool, f32)>, (bool, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, f64)>::insert as fn(&mut VecDeque<(bool, f64)>, usize, (bool, f64)));
        black_box(VecDeque::<(bool, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, f64)>, usize, (bool, f64)) -> &'a mut (bool, f64));
        black_box(push::<(bool, f64)> as fn(&mut VecDeque<(bool, f64)>, (bool, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, bool)>::insert as fn(&mut VecDeque<(bool, bool)>, usize, (bool, bool)));
        black_box(VecDeque::<(bool, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, bool)>, usize, (bool, bool)) -> &'a mut (bool, bool));
        black_box(push::<(bool, bool)> as fn(&mut VecDeque<(bool, bool)>, (bool, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, char)>::insert as fn(&mut VecDeque<(bool, char)>, usize, (bool, char)));
        black_box(VecDeque::<(bool, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, char)>, usize, (bool, char)) -> &'a mut (bool, char));
        black_box(push::<(bool, char)> as fn(&mut VecDeque<(bool, char)>, (bool, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, i32)>::insert as fn(&mut VecDeque<(bool, i32)>, usize, (bool, i32)));
        black_box(VecDeque::<(bool, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, i32)>, usize, (bool, i32)) -> &'a mut (bool, i32));
        black_box(push::<(bool, i32)> as fn(&mut VecDeque<(bool, i32)>, (bool, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, i64)>::insert as fn(&mut VecDeque<(bool, i64)>, usize, (bool, i64)));
        black_box(VecDeque::<(bool, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, i64)>, usize, (bool, i64)) -> &'a mut (bool, i64));
        black_box(push::<(bool, i64)> as fn(&mut VecDeque<(bool, i64)>, (bool, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, u8)>::insert as fn(&mut VecDeque<(char, u8)>, usize, (char, u8)));
        black_box(VecDeque::<(char, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, u8)>, usize, (char, u8)) -> &'a mut (char, u8));
        black_box(push::<(char, u8)> as fn(&mut VecDeque<(char, u8)>, (char, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, u16)>::insert as fn(&mut VecDeque<(char, u16)>, usize, (char, u16)));
        black_box(VecDeque::<(char, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, u16)>, usize, (char, u16)) -> &'a mut (char, u16));
        black_box(push::<(char, u16)> as fn(&mut VecDeque<(char, u16)>, (char, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, u32)>::insert as fn(&mut VecDeque<(char, u32)>, usize, (char, u32)));
        black_box(VecDeque::<(char, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, u32)>, usize, (char, u32)) -> &'a mut (char, u32));
        black_box(push::<(char, u32)> as fn(&mut VecDeque<(char, u32)>, (char, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, u64)>::insert as fn(&mut VecDeque<(char, u64)>, usize, (char, u64)));
        black_box(VecDeque::<(char, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, u64)>, usize, (char, u64)) -> &'a mut (char, u64));
        black_box(push::<(char, u64)> as fn(&mut VecDeque<(char, u64)>, (char, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, f32)>::insert as fn(&mut VecDeque<(char, f32)>, usize, (char, f32)));
        black_box(VecDeque::<(char, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, f32)>, usize, (char, f32)) -> &'a mut (char, f32));
        black_box(push::<(char, f32)> as fn(&mut VecDeque<(char, f32)>, (char, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, f64)>::insert as fn(&mut VecDeque<(char, f64)>, usize, (char, f64)));
        black_box(VecDeque::<(char, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, f64)>, usize, (char, f64)) -> &'a mut (char, f64));
        black_box(push::<(char, f64)> as fn(&mut VecDeque<(char, f64)>, (char, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, bool)>::insert as fn(&mut VecDeque<(char, bool)>, usize, (char, bool)));
        black_box(VecDeque::<(char, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, bool)>, usize, (char, bool)) -> &'a mut (char, bool));
        black_box(push::<(char, bool)> as fn(&mut VecDeque<(char, bool)>, (char, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, char)>::insert as fn(&mut VecDeque<(char, char)>, usize, (char, char)));
        black_box(VecDeque::<(char, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, char)>, usize, (char, char)) -> &'a mut (char, char));
        black_box(push::<(char, char)> as fn(&mut VecDeque<(char, char)>, (char, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, i32)>::insert as fn(&mut VecDeque<(char, i32)>, usize, (char, i32)));
        black_box(VecDeque::<(char, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, i32)>, usize, (char, i32)) -> &'a mut (char, i32));
        black_box(push::<(char, i32)> as fn(&mut VecDeque<(char, i32)>, (char, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(char, i64)>::insert as fn(&mut VecDeque<(char, i64)>, usize, (char, i64)));
        black_box(VecDeque::<(char, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(char, i64)>, usize, (char, i64)) -> &'a mut (char, i64));
        black_box(push::<(char, i64)> as fn(&mut VecDeque<(char, i64)>, (char, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, u8)>::insert as fn(&mut VecDeque<(i32, u8)>, usize, (i32, u8)));
        black_box(VecDeque::<(i32, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, u8)>, usize, (i32, u8)) -> &'a mut (i32, u8));
        black_box(push::<(i32, u8)> as fn(&mut VecDeque<(i32, u8)>, (i32, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, u16)>::insert as fn(&mut VecDeque<(i32, u16)>, usize, (i32, u16)));
        black_box(VecDeque::<(i32, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, u16)>, usize, (i32, u16)) -> &'a mut (i32, u16));
        black_box(push::<(i32, u16)> as fn(&mut VecDeque<(i32, u16)>, (i32, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, u32)>::insert as fn(&mut VecDeque<(i32, u32)>, usize, (i32, u32)));
        black_box(VecDeque::<(i32, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, u32)>, usize, (i32, u32)) -> &'a mut (i32, u32));
        black_box(push::<(i32, u32)> as fn(&mut VecDeque<(i32, u32)>, (i32, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, u64)>::insert as fn(&mut VecDeque<(i32, u64)>, usize, (i32, u64)));
        black_box(VecDeque::<(i32, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, u64)>, usize, (i32, u64)) -> &'a mut (i32, u64));
        black_box(push::<(i32, u64)> as fn(&mut VecDeque<(i32, u64)>, (i32, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, f32)>::insert as fn(&mut VecDeque<(i32, f32)>, usize, (i32, f32)));
        black_box(VecDeque::<(i32, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, f32)>, usize, (i32, f32)) -> &'a mut (i32, f32));
        black_box(push::<(i32, f32)> as fn(&mut VecDeque<(i32, f32)>, (i32, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, f64)>::insert as fn(&mut VecDeque<(i32, f64)>, usize, (i32, f64)));
        black_box(VecDeque::<(i32, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, f64)>, usize, (i32, f64)) -> &'a mut (i32, f64));
        black_box(push::<(i32, f64)> as fn(&mut VecDeque<(i32, f64)>, (i32, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, bool)>::insert as fn(&mut VecDeque<(i32, bool)>, usize, (i32, bool)));
        black_box(VecDeque::<(i32, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, bool)>, usize, (i32, bool)) -> &'a mut (i32, bool));
        black_box(push::<(i32, bool)> as fn(&mut VecDeque<(i32, bool)>, (i32, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, char)>::insert as fn(&mut VecDeque<(i32, char)>, usize, (i32, char)));
        black_box(VecDeque::<(i32, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, char)>, usize, (i32, char)) -> &'a mut (i32, char));
        black_box(push::<(i32, char)> as fn(&mut VecDeque<(i32, char)>, (i32, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, i32)>::insert as fn(&mut VecDeque<(i32, i32)>, usize, (i32, i32)));
        black_box(VecDeque::<(i32, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, i32)>, usize, (i32, i32)) -> &'a mut (i32, i32));
        black_box(push::<(i32, i32)> as fn(&mut VecDeque<(i32, i32)>, (i32, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i32, i64)>::insert as fn(&mut VecDeque<(i32, i64)>, usize, (i32, i64)));
        black_box(VecDeque::<(i32, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i32, i64)>, usize, (i32, i64)) -> &'a mut (i32, i64));
        black_box(push::<(i32, i64)> as fn(&mut VecDeque<(i32, i64)>, (i32, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, u8)>::insert as fn(&mut VecDeque<(i64, u8)>, usize, (i64, u8)));
        black_box(VecDeque::<(i64, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, u8)>, usize, (i64, u8)) -> &'a mut (i64, u8));
        black_box(push::<(i64, u8)> as fn(&mut VecDeque<(i64, u8)>, (i64, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, u16)>::insert as fn(&mut VecDeque<(i64, u16)>, usize, (i64, u16)));
        black_box(VecDeque::<(i64, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, u16)>, usize, (i64, u16)) -> &'a mut (i64, u16));
        black_box(push::<(i64, u16)> as fn(&mut VecDeque<(i64, u16)>, (i64, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, u32)>::insert as fn(&mut VecDeque<(i64, u32)>, usize, (i64, u32)));
        black_box(VecDeque::<(i64, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, u32)>, usize, (i64, u32)) -> &'a mut (i64, u32));
        black_box(push::<(i64, u32)> as fn(&mut VecDeque<(i64, u32)>, (i64, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, u64)>::insert as fn(&mut VecDeque<(i64, u64)>, usize, (i64, u64)));
        black_box(VecDeque::<(i64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, u64)>, usize, (i64, u64)) -> &'a mut (i64, u64));
        black_box(push::<(i64, u64)> as fn(&mut VecDeque<(i64, u64)>, (i64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, f32)>::insert as fn(&mut VecDeque<(i64, f32)>, usize, (i64, f32)));
        black_box(VecDeque::<(i64, f32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, f32)>, usize, (i64, f32)) -> &'a mut (i64, f32));
        black_box(push::<(i64, f32)> as fn(&mut VecDeque<(i64, f32)>, (i64, f32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, f64)>::insert as fn(&mut VecDeque<(i64, f64)>, usize, (i64, f64)));
        black_box(VecDeque::<(i64, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, f64)>, usize, (i64, f64)) -> &'a mut (i64, f64));
        black_box(push::<(i64, f64)> as fn(&mut VecDeque<(i64, f64)>, (i64, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, bool)>::insert as fn(&mut VecDeque<(i64, bool)>, usize, (i64, bool)));
        black_box(VecDeque::<(i64, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, bool)>, usize, (i64, bool)) -> &'a mut (i64, bool));
        black_box(push::<(i64, bool)> as fn(&mut VecDeque<(i64, bool)>, (i64, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, char)>::insert as fn(&mut VecDeque<(i64, char)>, usize, (i64, char)));
        black_box(VecDeque::<(i64, char)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, char)>, usize, (i64, char)) -> &'a mut (i64, char));
        black_box(push::<(i64, char)> as fn(&mut VecDeque<(i64, char)>, (i64, char)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, i32)>::insert as fn(&mut VecDeque<(i64, i32)>, usize, (i64, i32)));
        black_box(VecDeque::<(i64, i32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, i32)>, usize, (i64, i32)) -> &'a mut (i64, i32));
        black_box(push::<(i64, i32)> as fn(&mut VecDeque<(i64, i32)>, (i64, i32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(i64, i64)>::insert as fn(&mut VecDeque<(i64, i64)>, usize, (i64, i64)));
        black_box(VecDeque::<(i64, i64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(i64, i64)>, usize, (i64, i64)) -> &'a mut (i64, i64));
        black_box(push::<(i64, i64)> as fn(&mut VecDeque<(i64, i64)>, (i64, i64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 1]>::insert as fn(&mut VecDeque<[u8; 1]>, usize, [u8; 1]));
        black_box(VecDeque::<[u8; 1]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 1]>, usize, [u8; 1]) -> &'a mut [u8; 1]);
        black_box(push::<[u8; 1]> as fn(&mut VecDeque<[u8; 1]>, [u8; 1]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 2]>::insert as fn(&mut VecDeque<[u8; 2]>, usize, [u8; 2]));
        black_box(VecDeque::<[u8; 2]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 2]>, usize, [u8; 2]) -> &'a mut [u8; 2]);
        black_box(push::<[u8; 2]> as fn(&mut VecDeque<[u8; 2]>, [u8; 2]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 3]>::insert as fn(&mut VecDeque<[u8; 3]>, usize, [u8; 3]));
        black_box(VecDeque::<[u8; 3]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 3]>, usize, [u8; 3]) -> &'a mut [u8; 3]);
        black_box(push::<[u8; 3]> as fn(&mut VecDeque<[u8; 3]>, [u8; 3]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 4]>::insert as fn(&mut VecDeque<[u8; 4]>, usize, [u8; 4]));
        black_box(VecDeque::<[u8; 4]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 4]>, usize, [u8; 4]) -> &'a mut [u8; 4]);
        black_box(push::<[u8; 4]> as fn(&mut VecDeque<[u8; 4]>, [u8; 4]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 5]>::insert as fn(&mut VecDeque<[u8; 5]>, usize, [u8; 5]));
        black_box(VecDeque::<[u8; 5]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 5]>, usize, [u8; 5]) -> &'a mut [u8; 5]);
        black_box(push::<[u8; 5]> as fn(&mut VecDeque<[u8; 5]>, [u8; 5]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 6]>::insert as fn(&mut VecDeque<[u8; 6]>, usize, [u8; 6]));
        black_box(VecDeque::<[u8; 6]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 6]>, usize, [u8; 6]) -> &'a mut [u8; 6]);
        black_box(push::<[u8; 6]> as fn(&mut VecDeque<[u8; 6]>, [u8; 6]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 7]>::insert as fn(&mut VecDeque<[u8; 7]>, usize, [u8; 7]));
        black_box(VecDeque::<[u8; 7]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 7]>, usize, [u8; 7]) -> &'a mut [u8; 7]);
        black_box(push::<[u8; 7]> as fn(&mut VecDeque<[u8; 7]>, [u8; 7]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 8]>::insert as fn(&mut VecDeque<[u8; 8]>, usize, [u8; 8]));
        black_box(VecDeque::<[u8; 8]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 8]>, usize, [u8; 8]) -> &'a mut [u8; 8]);
        black_box(push::<[u8; 8]> as fn(&mut VecDeque<[u8; 8]>, [u8; 8]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 9]>::insert as fn(&mut VecDeque<[u8; 9]>, usize, [u8; 9]));
        black_box(VecDeque::<[u8; 9]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 9]>, usize, [u8; 9]) -> &'a mut [u8; 9]);
        black_box(push::<[u8; 9]> as fn(&mut VecDeque<[u8; 9]>, [u8; 9]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 10]>::insert as fn(&mut VecDeque<[u8; 10]>, usize, [u8; 10]));
        black_box(VecDeque::<[u8; 10]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 10]>, usize, [u8; 10]) -> &'a mut [u8; 10]);
        black_box(push::<[u8; 10]> as fn(&mut VecDeque<[u8; 10]>, [u8; 10]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 11]>::insert as fn(&mut VecDeque<[u8; 11]>, usize, [u8; 11]));
        black_box(VecDeque::<[u8; 11]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 11]>, usize, [u8; 11]) -> &'a mut [u8; 11]);
        black_box(push::<[u8; 11]> as fn(&mut VecDeque<[u8; 11]>, [u8; 11]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 12]>::insert as fn(&mut VecDeque<[u8; 12]>, usize, [u8; 12]));
        black_box(VecDeque::<[u8; 12]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 12]>, usize, [u8; 12]) -> &'a mut [u8; 12]);
        black_box(push::<[u8; 12]> as fn(&mut VecDeque<[u8; 12]>, [u8; 12]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 13]>::insert as fn(&mut VecDeque<[u8; 13]>, usize, [u8; 13]));
        black_box(VecDeque::<[u8; 13]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 13]>, usize, [u8; 13]) -> &'a mut [u8; 13]);
        black_box(push::<[u8; 13]> as fn(&mut VecDeque<[u8; 13]>, [u8; 13]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 14]>::insert as fn(&mut VecDeque<[u8; 14]>, usize, [u8; 14]));
        black_box(VecDeque::<[u8; 14]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 14]>, usize, [u8; 14]) -> &'a mut [u8; 14]);
        black_box(push::<[u8; 14]> as fn(&mut VecDeque<[u8; 14]>, [u8; 14]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 15]>::insert as fn(&mut VecDeque<[u8; 15]>, usize, [u8; 15]));
        black_box(VecDeque::<[u8; 15]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 15]>, usize, [u8; 15]) -> &'a mut [u8; 15]);
        black_box(push::<[u8; 15]> as fn(&mut VecDeque<[u8; 15]>, [u8; 15]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 16]>::insert as fn(&mut VecDeque<[u8; 16]>, usize, [u8; 16]));
        black_box(VecDeque::<[u8; 16]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 16]>, usize, [u8; 16]) -> &'a mut [u8; 16]);
        black_box(push::<[u8; 16]> as fn(&mut VecDeque<[u8; 16]>, [u8; 16]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 17]>::insert as fn(&mut VecDeque<[u8; 17]>, usize, [u8; 17]));
        black_box(VecDeque::<[u8; 17]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 17]>, usize, [u8; 17]) -> &'a mut [u8; 17]);
        black_box(push::<[u8; 17]> as fn(&mut VecDeque<[u8; 17]>, [u8; 17]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 18]>::insert as fn(&mut VecDeque<[u8; 18]>, usize, [u8; 18]));
        black_box(VecDeque::<[u8; 18]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 18]>, usize, [u8; 18]) -> &'a mut [u8; 18]);
        black_box(push::<[u8; 18]> as fn(&mut VecDeque<[u8; 18]>, [u8; 18]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 19]>::insert as fn(&mut VecDeque<[u8; 19]>, usize, [u8; 19]));
        black_box(VecDeque::<[u8; 19]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 19]>, usize, [u8; 19]) -> &'a mut [u8; 19]);
        black_box(push::<[u8; 19]> as fn(&mut VecDeque<[u8; 19]>, [u8; 19]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 20]>::insert as fn(&mut VecDeque<[u8; 20]>, usize, [u8; 20]));
        black_box(VecDeque::<[u8; 20]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 20]>, usize, [u8; 20]) -> &'a mut [u8; 20]);
        black_box(push::<[u8; 20]> as fn(&mut VecDeque<[u8; 20]>, [u8; 20]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 21]>::insert as fn(&mut VecDeque<[u8; 21]>, usize, [u8; 21]));
        black_box(VecDeque::<[u8; 21]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 21]>, usize, [u8; 21]) -> &'a mut [u8; 21]);
        black_box(push::<[u8; 21]> as fn(&mut VecDeque<[u8; 21]>, [u8; 21]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 22]>::insert as fn(&mut VecDeque<[u8; 22]>, usize, [u8; 22]));
        black_box(VecDeque::<[u8; 22]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 22]>, usize, [u8; 22]) -> &'a mut [u8; 22]);
        black_box(push::<[u8; 22]> as fn(&mut VecDeque<[u8; 22]>, [u8; 22]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 23]>::insert as fn(&mut VecDeque<[u8; 23]>, usize, [u8; 23]));
        black_box(VecDeque::<[u8; 23]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 23]>, usize, [u8; 23]) -> &'a mut [u8; 23]);
        black_box(push::<[u8; 23]> as fn(&mut VecDeque<[u8; 23]>, [u8; 23]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 24]>::insert as fn(&mut VecDeque<[u8; 24]>, usize, [u8; 24]));
        black_box(VecDeque::<[u8; 24]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 24]>, usize, [u8; 24]) -> &'a mut [u8; 24]);
        black_box(push::<[u8; 24]> as fn(&mut VecDeque<[u8; 24]>, [u8; 24]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 25]>::insert as fn(&mut VecDeque<[u8; 25]>, usize, [u8; 25]));
        black_box(VecDeque::<[u8; 25]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 25]>, usize, [u8; 25]) -> &'a mut [u8; 25]);
        black_box(push::<[u8; 25]> as fn(&mut VecDeque<[u8; 25]>, [u8; 25]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 26]>::insert as fn(&mut VecDeque<[u8; 26]>, usize, [u8; 26]));
        black_box(VecDeque::<[u8; 26]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 26]>, usize, [u8; 26]) -> &'a mut [u8; 26]);
        black_box(push::<[u8; 26]> as fn(&mut VecDeque<[u8; 26]>, [u8; 26]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 27]>::insert as fn(&mut VecDeque<[u8; 27]>, usize, [u8; 27]));
        black_box(VecDeque::<[u8; 27]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 27]>, usize, [u8; 27]) -> &'a mut [u8; 27]);
        black_box(push::<[u8; 27]> as fn(&mut VecDeque<[u8; 27]>, [u8; 27]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 28]>::insert as fn(&mut VecDeque<[u8; 28]>, usize, [u8; 28]));
        black_box(VecDeque::<[u8; 28]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 28]>, usize, [u8; 28]) -> &'a mut [u8; 28]);
        black_box(push::<[u8; 28]> as fn(&mut VecDeque<[u8; 28]>, [u8; 28]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 29]>::insert as fn(&mut VecDeque<[u8; 29]>, usize, [u8; 29]));
        black_box(VecDeque::<[u8; 29]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 29]>, usize, [u8; 29]) -> &'a mut [u8; 29]);
        black_box(push::<[u8; 29]> as fn(&mut VecDeque<[u8; 29]>, [u8; 29]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 30]>::insert as fn(&mut VecDeque<[u8; 30]>, usize, [u8; 30]));
        black_box(VecDeque::<[u8; 30]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 30]>, usize, [u8; 30]) -> &'a mut [u8; 30]);
        black_box(push::<[u8; 30]> as fn(&mut VecDeque<[u8; 30]>, [u8; 30]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 31]>::insert as fn(&mut VecDeque<[u8; 31]>, usize, [u8; 31]));
        black_box(VecDeque::<[u8; 31]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 31]>, usize, [u8; 31]) -> &'a mut [u8; 31]);
        black_box(push::<[u8; 31]> as fn(&mut VecDeque<[u8; 31]>, [u8; 31]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 32]>::insert as fn(&mut VecDeque<[u8; 32]>, usize, [u8; 32]));
        black_box(VecDeque::<[u8; 32]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 32]>, usize, [u8; 32]) -> &'a mut [u8; 32]);
        black_box(push::<[u8; 32]> as fn(&mut VecDeque<[u8; 32]>, [u8; 32]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 36]>::insert as fn(&mut VecDeque<[u8; 36]>, usize, [u8; 36]));
        black_box(VecDeque::<[u8; 36]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 36]>, usize, [u8; 36]) -> &'a mut [u8; 36]);
        black_box(push::<[u8; 36]> as fn(&mut VecDeque<[u8; 36]>, [u8; 36]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 40]>::insert as fn(&mut VecDeque<[u8; 40]>, usize, [u8; 40]));
        black_box(VecDeque::<[u8; 40]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 40]>, usize, [u8; 40]) -> &'a mut [u8; 40]);
        black_box(push::<[u8; 40]> as fn(&mut VecDeque<[u8; 40]>, [u8; 40]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 44]>::insert as fn(&mut VecDeque<[u8; 44]>, usize, [u8; 44]));
        black_box(VecDeque::<[u8; 44]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 44]>, usize, [u8; 44]) -> &'a mut [u8; 44]);
        black_box(push::<[u8; 44]> as fn(&mut VecDeque<[u8; 44]>, [u8; 44]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 48]>::insert as fn(&mut VecDeque<[u8; 48]>, usize, [u8; 48]));
        black_box(VecDeque::<[u8; 48]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 48]>, usize, [u8; 48]) -> &'a mut [u8; 48]);
        black_box(push::<[u8; 48]> as fn(&mut VecDeque<[u8; 48]>, [u8; 48]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 56]>::insert as fn(&mut VecDeque<[u8; 56]>, usize, [u8; 56]));
        black_box(VecDeque::<[u8; 56]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 56]>, usize, [u8; 56]) -> &'a mut [u8; 56]);
        black_box(push::<[u8; 56]> as fn(&mut VecDeque<[u8; 56]>, [u8; 56]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 64]>::insert as fn(&mut VecDeque<[u8; 64]>, usize, [u8; 64]));
        black_box(VecDeque::<[u8; 64]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 64]>, usize, [u8; 64]) -> &'a mut [u8; 64]);
        black_box(push::<[u8; 64]> as fn(&mut VecDeque<[u8; 64]>, [u8; 64]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 72]>::insert as fn(&mut VecDeque<[u8; 72]>, usize, [u8; 72]));
        black_box(VecDeque::<[u8; 72]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 72]>, usize, [u8; 72]) -> &'a mut [u8; 72]);
        black_box(push::<[u8; 72]> as fn(&mut VecDeque<[u8; 72]>, [u8; 72]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 80]>::insert as fn(&mut VecDeque<[u8; 80]>, usize, [u8; 80]));
        black_box(VecDeque::<[u8; 80]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 80]>, usize, [u8; 80]) -> &'a mut [u8; 80]);
        black_box(push::<[u8; 80]> as fn(&mut VecDeque<[u8; 80]>, [u8; 80]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 96]>::insert as fn(&mut VecDeque<[u8; 96]>, usize, [u8; 96]));
        black_box(VecDeque::<[u8; 96]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 96]>, usize, [u8; 96]) -> &'a mut [u8; 96]);
        black_box(push::<[u8; 96]> as fn(&mut VecDeque<[u8; 96]>, [u8; 96]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u8; 128]>::insert as fn(&mut VecDeque<[u8; 128]>, usize, [u8; 128]));
        black_box(VecDeque::<[u8; 128]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u8; 128]>, usize, [u8; 128]) -> &'a mut [u8; 128]);
        black_box(push::<[u8; 128]> as fn(&mut VecDeque<[u8; 128]>, [u8; 128]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u16; 1]>::insert as fn(&mut VecDeque<[u16; 1]>, usize, [u16; 1]));
        black_box(VecDeque::<[u16; 1]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u16; 1]>, usize, [u16; 1]) -> &'a mut [u16; 1]);
        black_box(push::<[u16; 1]> as fn(&mut VecDeque<[u16; 1]>, [u16; 1]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u16; 2]>::insert as fn(&mut VecDeque<[u16; 2]>, usize, [u16; 2]));
        black_box(VecDeque::<[u16; 2]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u16; 2]>, usize, [u16; 2]) -> &'a mut [u16; 2]);
        black_box(push::<[u16; 2]> as fn(&mut VecDeque<[u16; 2]>, [u16; 2]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u16; 3]>::insert as fn(&mut VecDeque<[u16; 3]>, usize, [u16; 3]));
        black_box(VecDeque::<[u16; 3]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u16; 3]>, usize, [u16; 3]) -> &'a mut [u16; 3]);
        black_box(push::<[u16; 3]> as fn(&mut VecDeque<[u16; 3]>, [u16; 3]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u16; 4]>::insert as fn(&mut VecDeque<[u16; 4]>, usize, [u16; 4]));
        black_box(VecDeque::<[u16; 4]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u16; 4]>, usize, [u16; 4]) -> &'a mut [u16; 4]);
        black_box(push::<[u16; 4]> as fn(&mut VecDeque<[u16; 4]>, [u16; 4]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u16; 5]>::insert as fn(&mut VecDeque<[u16; 5]>, usize, [u16; 5]));
        black_box(VecDeque::<[u16; 5]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u16; 5]>, usize, [u16; 5]) -> &'a mut [u16; 5]);
        black_box(push::<[u16; 5]> as fn(&mut VecDeque<[u16; 5]>, [u16; 5]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u16; 6]>::insert as fn(&mut VecDeque<[u16; 6]>, usize, [u16; 6]));
        black_box(VecDeque::<[u16; 6]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u16; 6]>, usize, [u16; 6]) -> &'a mut [u16; 6]);
        black_box(push::<[u16; 6]> as fn(&mut VecDeque<[u16; 6]>, [u16; 6]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u16; 7]>::insert as fn(&mut VecDeque<[u16; 7]>, usize, [u16; 7]));
        black_box(VecDeque::<[u16; 7]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u16; 7]>, usize, [u16; 7]) -> &'a mut [u16; 7]);
        black_box(push::<[u16; 7]> as fn(&mut VecDeque<[u16; 7]>, [u16; 7]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u16; 8]>::insert as fn(&mut VecDeque<[u16; 8]>, usize, [u16; 8]));
        black_box(VecDeque::<[u16; 8]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u16; 8]>, usize, [u16; 8]) -> &'a mut [u16; 8]);
        black_box(push::<[u16; 8]> as fn(&mut VecDeque<[u16; 8]>, [u16; 8]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 1]>::insert as fn(&mut VecDeque<[u32; 1]>, usize, [u32; 1]));
        black_box(VecDeque::<[u32; 1]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 1]>, usize, [u32; 1]) -> &'a mut [u32; 1]);
        black_box(push::<[u32; 1]> as fn(&mut VecDeque<[u32; 1]>, [u32; 1]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 2]>::insert as fn(&mut VecDeque<[u32; 2]>, usize, [u32; 2]));
        black_box(VecDeque::<[u32; 2]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 2]>, usize, [u32; 2]) -> &'a mut [u32; 2]);
        black_box(push::<[u32; 2]> as fn(&mut VecDeque<[u32; 2]>, [u32; 2]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 3]>::insert as fn(&mut VecDeque<[u32; 3]>, usize, [u32; 3]));
        black_box(VecDeque::<[u32; 3]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 3]>, usize, [u32; 3]) -> &'a mut [u32; 3]);
        black_box(push::<[u32; 3]> as fn(&mut VecDeque<[u32; 3]>, [u32; 3]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 4]>::insert as fn(&mut VecDeque<[u32; 4]>, usize, [u32; 4]));
        black_box(VecDeque::<[u32; 4]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 4]>, usize, [u32; 4]) -> &'a mut [u32; 4]);
        black_box(push::<[u32; 4]> as fn(&mut VecDeque<[u32; 4]>, [u32; 4]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 5]>::insert as fn(&mut VecDeque<[u32; 5]>, usize, [u32; 5]));
        black_box(VecDeque::<[u32; 5]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 5]>, usize, [u32; 5]) -> &'a mut [u32; 5]);
        black_box(push::<[u32; 5]> as fn(&mut VecDeque<[u32; 5]>, [u32; 5]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 6]>::insert as fn(&mut VecDeque<[u32; 6]>, usize, [u32; 6]));
        black_box(VecDeque::<[u32; 6]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 6]>, usize, [u32; 6]) -> &'a mut [u32; 6]);
        black_box(push::<[u32; 6]> as fn(&mut VecDeque<[u32; 6]>, [u32; 6]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 7]>::insert as fn(&mut VecDeque<[u32; 7]>, usize, [u32; 7]));
        black_box(VecDeque::<[u32; 7]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 7]>, usize, [u32; 7]) -> &'a mut [u32; 7]);
        black_box(push::<[u32; 7]> as fn(&mut VecDeque<[u32; 7]>, [u32; 7]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 8]>::insert as fn(&mut VecDeque<[u32; 8]>, usize, [u32; 8]));
        black_box(VecDeque::<[u32; 8]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 8]>, usize, [u32; 8]) -> &'a mut [u32; 8]);
        black_box(push::<[u32; 8]> as fn(&mut VecDeque<[u32; 8]>, [u32; 8]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 9]>::insert as fn(&mut VecDeque<[u32; 9]>, usize, [u32; 9]));
        black_box(VecDeque::<[u32; 9]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 9]>, usize, [u32; 9]) -> &'a mut [u32; 9]);
        black_box(push::<[u32; 9]> as fn(&mut VecDeque<[u32; 9]>, [u32; 9]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 10]>::insert as fn(&mut VecDeque<[u32; 10]>, usize, [u32; 10]));
        black_box(VecDeque::<[u32; 10]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 10]>, usize, [u32; 10]) -> &'a mut [u32; 10]);
        black_box(push::<[u32; 10]> as fn(&mut VecDeque<[u32; 10]>, [u32; 10]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 11]>::insert as fn(&mut VecDeque<[u32; 11]>, usize, [u32; 11]));
        black_box(VecDeque::<[u32; 11]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 11]>, usize, [u32; 11]) -> &'a mut [u32; 11]);
        black_box(push::<[u32; 11]> as fn(&mut VecDeque<[u32; 11]>, [u32; 11]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 12]>::insert as fn(&mut VecDeque<[u32; 12]>, usize, [u32; 12]));
        black_box(VecDeque::<[u32; 12]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 12]>, usize, [u32; 12]) -> &'a mut [u32; 12]);
        black_box(push::<[u32; 12]> as fn(&mut VecDeque<[u32; 12]>, [u32; 12]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 13]>::insert as fn(&mut VecDeque<[u32; 13]>, usize, [u32; 13]));
        black_box(VecDeque::<[u32; 13]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 13]>, usize, [u32; 13]) -> &'a mut [u32; 13]);
        black_box(push::<[u32; 13]> as fn(&mut VecDeque<[u32; 13]>, [u32; 13]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 14]>::insert as fn(&mut VecDeque<[u32; 14]>, usize, [u32; 14]));
        black_box(VecDeque::<[u32; 14]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 14]>, usize, [u32; 14]) -> &'a mut [u32; 14]);
        black_box(push::<[u32; 14]> as fn(&mut VecDeque<[u32; 14]>, [u32; 14]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 15]>::insert as fn(&mut VecDeque<[u32; 15]>, usize, [u32; 15]));
        black_box(VecDeque::<[u32; 15]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 15]>, usize, [u32; 15]) -> &'a mut [u32; 15]);
        black_box(push::<[u32; 15]> as fn(&mut VecDeque<[u32; 15]>, [u32; 15]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u32; 16]>::insert as fn(&mut VecDeque<[u32; 16]>, usize, [u32; 16]));
        black_box(VecDeque::<[u32; 16]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u32; 16]>, usize, [u32; 16]) -> &'a mut [u32; 16]);
        black_box(push::<[u32; 16]> as fn(&mut VecDeque<[u32; 16]>, [u32; 16]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 1]>::insert as fn(&mut VecDeque<[u64; 1]>, usize, [u64; 1]));
        black_box(VecDeque::<[u64; 1]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 1]>, usize, [u64; 1]) -> &'a mut [u64; 1]);
        black_box(push::<[u64; 1]> as fn(&mut VecDeque<[u64; 1]>, [u64; 1]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 2]>::insert as fn(&mut VecDeque<[u64; 2]>, usize, [u64; 2]));
        black_box(VecDeque::<[u64; 2]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 2]>, usize, [u64; 2]) -> &'a mut [u64; 2]);
        black_box(push::<[u64; 2]> as fn(&mut VecDeque<[u64; 2]>, [u64; 2]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 3]>::insert as fn(&mut VecDeque<[u64; 3]>, usize, [u64; 3]));
        black_box(VecDeque::<[u64; 3]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 3]>, usize, [u64; 3]) -> &'a mut [u64; 3]);
        black_box(push::<[u64; 3]> as fn(&mut VecDeque<[u64; 3]>, [u64; 3]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 4]>::insert as fn(&mut VecDeque<[u64; 4]>, usize, [u64; 4]));
        black_box(VecDeque::<[u64; 4]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 4]>, usize, [u64; 4]) -> &'a mut [u64; 4]);
        black_box(push::<[u64; 4]> as fn(&mut VecDeque<[u64; 4]>, [u64; 4]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 5]>::insert as fn(&mut VecDeque<[u64; 5]>, usize, [u64; 5]));
        black_box(VecDeque::<[u64; 5]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 5]>, usize, [u64; 5]) -> &'a mut [u64; 5]);
        black_box(push::<[u64; 5]> as fn(&mut VecDeque<[u64; 5]>, [u64; 5]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 6]>::insert as fn(&mut VecDeque<[u64; 6]>, usize, [u64; 6]));
        black_box(VecDeque::<[u64; 6]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 6]>, usize, [u64; 6]) -> &'a mut [u64; 6]);
        black_box(push::<[u64; 6]> as fn(&mut VecDeque<[u64; 6]>, [u64; 6]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 7]>::insert as fn(&mut VecDeque<[u64; 7]>, usize, [u64; 7]));
        black_box(VecDeque::<[u64; 7]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 7]>, usize, [u64; 7]) -> &'a mut [u64; 7]);
        black_box(push::<[u64; 7]> as fn(&mut VecDeque<[u64; 7]>, [u64; 7]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 8]>::insert as fn(&mut VecDeque<[u64; 8]>, usize, [u64; 8]));
        black_box(VecDeque::<[u64; 8]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 8]>, usize, [u64; 8]) -> &'a mut [u64; 8]);
        black_box(push::<[u64; 8]> as fn(&mut VecDeque<[u64; 8]>, [u64; 8]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 9]>::insert as fn(&mut VecDeque<[u64; 9]>, usize, [u64; 9]));
        black_box(VecDeque::<[u64; 9]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 9]>, usize, [u64; 9]) -> &'a mut [u64; 9]);
        black_box(push::<[u64; 9]> as fn(&mut VecDeque<[u64; 9]>, [u64; 9]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 10]>::insert as fn(&mut VecDeque<[u64; 10]>, usize, [u64; 10]));
        black_box(VecDeque::<[u64; 10]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 10]>, usize, [u64; 10]) -> &'a mut [u64; 10]);
        black_box(push::<[u64; 10]> as fn(&mut VecDeque<[u64; 10]>, [u64; 10]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 11]>::insert as fn(&mut VecDeque<[u64; 11]>, usize, [u64; 11]));
        black_box(VecDeque::<[u64; 11]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 11]>, usize, [u64; 11]) -> &'a mut [u64; 11]);
        black_box(push::<[u64; 11]> as fn(&mut VecDeque<[u64; 11]>, [u64; 11]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 12]>::insert as fn(&mut VecDeque<[u64; 12]>, usize, [u64; 12]));
        black_box(VecDeque::<[u64; 12]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 12]>, usize, [u64; 12]) -> &'a mut [u64; 12]);
        black_box(push::<[u64; 12]> as fn(&mut VecDeque<[u64; 12]>, [u64; 12]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 13]>::insert as fn(&mut VecDeque<[u64; 13]>, usize, [u64; 13]));
        black_box(VecDeque::<[u64; 13]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 13]>, usize, [u64; 13]) -> &'a mut [u64; 13]);
        black_box(push::<[u64; 13]> as fn(&mut VecDeque<[u64; 13]>, [u64; 13]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 14]>::insert as fn(&mut VecDeque<[u64; 14]>, usize, [u64; 14]));
        black_box(VecDeque::<[u64; 14]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 14]>, usize, [u64; 14]) -> &'a mut [u64; 14]);
        black_box(push::<[u64; 14]> as fn(&mut VecDeque<[u64; 14]>, [u64; 14]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 15]>::insert as fn(&mut VecDeque<[u64; 15]>, usize, [u64; 15]));
        black_box(VecDeque::<[u64; 15]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 15]>, usize, [u64; 15]) -> &'a mut [u64; 15]);
        black_box(push::<[u64; 15]> as fn(&mut VecDeque<[u64; 15]>, [u64; 15]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 16]>::insert as fn(&mut VecDeque<[u64; 16]>, usize, [u64; 16]));
        black_box(VecDeque::<[u64; 16]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 16]>, usize, [u64; 16]) -> &'a mut [u64; 16]);
        black_box(push::<[u64; 16]> as fn(&mut VecDeque<[u64; 16]>, [u64; 16]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 17]>::insert as fn(&mut VecDeque<[u64; 17]>, usize, [u64; 17]));
        black_box(VecDeque::<[u64; 17]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 17]>, usize, [u64; 17]) -> &'a mut [u64; 17]);
        black_box(push::<[u64; 17]> as fn(&mut VecDeque<[u64; 17]>, [u64; 17]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 18]>::insert as fn(&mut VecDeque<[u64; 18]>, usize, [u64; 18]));
        black_box(VecDeque::<[u64; 18]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 18]>, usize, [u64; 18]) -> &'a mut [u64; 18]);
        black_box(push::<[u64; 18]> as fn(&mut VecDeque<[u64; 18]>, [u64; 18]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 19]>::insert as fn(&mut VecDeque<[u64; 19]>, usize, [u64; 19]));
        black_box(VecDeque::<[u64; 19]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 19]>, usize, [u64; 19]) -> &'a mut [u64; 19]);
        black_box(push::<[u64; 19]> as fn(&mut VecDeque<[u64; 19]>, [u64; 19]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 20]>::insert as fn(&mut VecDeque<[u64; 20]>, usize, [u64; 20]));
        black_box(VecDeque::<[u64; 20]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 20]>, usize, [u64; 20]) -> &'a mut [u64; 20]);
        black_box(push::<[u64; 20]> as fn(&mut VecDeque<[u64; 20]>, [u64; 20]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 21]>::insert as fn(&mut VecDeque<[u64; 21]>, usize, [u64; 21]));
        black_box(VecDeque::<[u64; 21]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 21]>, usize, [u64; 21]) -> &'a mut [u64; 21]);
        black_box(push::<[u64; 21]> as fn(&mut VecDeque<[u64; 21]>, [u64; 21]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 22]>::insert as fn(&mut VecDeque<[u64; 22]>, usize, [u64; 22]));
        black_box(VecDeque::<[u64; 22]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 22]>, usize, [u64; 22]) -> &'a mut [u64; 22]);
        black_box(push::<[u64; 22]> as fn(&mut VecDeque<[u64; 22]>, [u64; 22]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 23]>::insert as fn(&mut VecDeque<[u64; 23]>, usize, [u64; 23]));
        black_box(VecDeque::<[u64; 23]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 23]>, usize, [u64; 23]) -> &'a mut [u64; 23]);
        black_box(push::<[u64; 23]> as fn(&mut VecDeque<[u64; 23]>, [u64; 23]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u64; 24]>::insert as fn(&mut VecDeque<[u64; 24]>, usize, [u64; 24]));
        black_box(VecDeque::<[u64; 24]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u64; 24]>, usize, [u64; 24]) -> &'a mut [u64; 24]);
        black_box(push::<[u64; 24]> as fn(&mut VecDeque<[u64; 24]>, [u64; 24]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u128; 1]>::insert as fn(&mut VecDeque<[u128; 1]>, usize, [u128; 1]));
        black_box(VecDeque::<[u128; 1]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u128; 1]>, usize, [u128; 1]) -> &'a mut [u128; 1]);
        black_box(push::<[u128; 1]> as fn(&mut VecDeque<[u128; 1]>, [u128; 1]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u128; 2]>::insert as fn(&mut VecDeque<[u128; 2]>, usize, [u128; 2]));
        black_box(VecDeque::<[u128; 2]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u128; 2]>, usize, [u128; 2]) -> &'a mut [u128; 2]);
        black_box(push::<[u128; 2]> as fn(&mut VecDeque<[u128; 2]>, [u128; 2]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u128; 3]>::insert as fn(&mut VecDeque<[u128; 3]>, usize, [u128; 3]));
        black_box(VecDeque::<[u128; 3]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u128; 3]>, usize, [u128; 3]) -> &'a mut [u128; 3]);
        black_box(push::<[u128; 3]> as fn(&mut VecDeque<[u128; 3]>, [u128; 3]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<[u128; 4]>::insert as fn(&mut VecDeque<[u128; 4]>, usize, [u128; 4]));
        black_box(VecDeque::<[u128; 4]>::insert_mut as for<'a> fn(&'a mut VecDeque<[u128; 4]>, usize, [u128; 4]) -> &'a mut [u128; 4]);
        black_box(push::<[u128; 4]> as fn(&mut VecDeque<[u128; 4]>, [u128; 4]));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u64, u64)>::insert as fn(&mut VecDeque<(u64, u64, u64)>, usize, (u64, u64, u64)));
        black_box(VecDeque::<(u64, u64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u64, u64)>, usize, (u64, u64, u64)) -> &'a mut (u64, u64, u64));
        black_box(push::<(u64, u64, u64)> as fn(&mut VecDeque<(u64, u64, u64)>, (u64, u64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u32, u64)>::insert as fn(&mut VecDeque<(u32, u32, u64)>, usize, (u32, u32, u64)));
        black_box(VecDeque::<(u32, u32, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u32, u64)>, usize, (u32, u32, u64)) -> &'a mut (u32, u32, u64));
        black_box(push::<(u32, u32, u64)> as fn(&mut VecDeque<(u32, u32, u64)>, (u32, u32, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u32, u32)>::insert as fn(&mut VecDeque<(u64, u32, u32)>, usize, (u64, u32, u32)));
        black_box(VecDeque::<(u64, u32, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u32, u32)>, usize, (u64, u32, u32)) -> &'a mut (u64, u32, u32));
        black_box(push::<(u64, u32, u32)> as fn(&mut VecDeque<(u64, u32, u32)>, (u64, u32, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u64, u32)>::insert as fn(&mut VecDeque<(u32, u64, u32)>, usize, (u32, u64, u32)));
        black_box(VecDeque::<(u32, u64, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u64, u32)>, usize, (u32, u64, u32)) -> &'a mut (u32, u64, u32));
        black_box(push::<(u32, u64, u32)> as fn(&mut VecDeque<(u32, u64, u32)>, (u32, u64, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, u64, u64)>::insert as fn(&mut VecDeque<(u8, u64, u64)>, usize, (u8, u64, u64)));
        black_box(VecDeque::<(u8, u64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, u64, u64)>, usize, (u8, u64, u64)) -> &'a mut (u8, u64, u64));
        black_box(push::<(u8, u64, u64)> as fn(&mut VecDeque<(u8, u64, u64)>, (u8, u64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u64, u8)>::insert as fn(&mut VecDeque<(u64, u64, u8)>, usize, (u64, u64, u8)));
        black_box(VecDeque::<(u64, u64, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u64, u8)>, usize, (u64, u64, u8)) -> &'a mut (u64, u64, u8));
        black_box(push::<(u64, u64, u8)> as fn(&mut VecDeque<(u64, u64, u8)>, (u64, u64, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u8, u64)>::insert as fn(&mut VecDeque<(u64, u8, u64)>, usize, (u64, u8, u64)));
        black_box(VecDeque::<(u64, u8, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u8, u64)>, usize, (u64, u8, u64)) -> &'a mut (u64, u8, u64));
        black_box(push::<(u64, u8, u64)> as fn(&mut VecDeque<(u64, u8, u64)>, (u64, u8, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, f64, f64)>::insert as fn(&mut VecDeque<(f64, f64, f64)>, usize, (f64, f64, f64)));
        black_box(VecDeque::<(f64, f64, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, f64, f64)>, usize, (f64, f64, f64)) -> &'a mut (f64, f64, f64));
        black_box(push::<(f64, f64, f64)> as fn(&mut VecDeque<(f64, f64, f64)>, (f64, f64, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u64, u64, u64)>::insert as fn(&mut VecDeque<(u64, u64, u64, u64)>, usize, (u64, u64, u64, u64)));
        black_box(VecDeque::<(u64, u64, u64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u64, u64, u64)>, usize, (u64, u64, u64, u64)) -> &'a mut (u64, u64, u64, u64));
        black_box(push::<(u64, u64, u64, u64)> as fn(&mut VecDeque<(u64, u64, u64, u64)>, (u64, u64, u64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, f64, f64)>::insert as fn(&mut VecDeque<(u64, f64, f64)>, usize, (u64, f64, f64)));
        black_box(VecDeque::<(u64, f64, f64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, f64, f64)>, usize, (u64, f64, f64)) -> &'a mut (u64, f64, f64));
        black_box(push::<(u64, f64, f64)> as fn(&mut VecDeque<(u64, f64, f64)>, (u64, f64, f64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(f64, u64, u64)>::insert as fn(&mut VecDeque<(f64, u64, u64)>, usize, (f64, u64, u64)));
        black_box(VecDeque::<(f64, u64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(f64, u64, u64)>, usize, (f64, u64, u64)) -> &'a mut (f64, u64, u64));
        black_box(push::<(f64, u64, u64)> as fn(&mut VecDeque<(f64, u64, u64)>, (f64, u64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u64, bool)>::insert as fn(&mut VecDeque<(u64, u64, bool)>, usize, (u64, u64, bool)));
        black_box(VecDeque::<(u64, u64, bool)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u64, bool)>, usize, (u64, u64, bool)) -> &'a mut (u64, u64, bool));
        black_box(push::<(u64, u64, bool)> as fn(&mut VecDeque<(u64, u64, bool)>, (u64, u64, bool)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(bool, u64, u64)>::insert as fn(&mut VecDeque<(bool, u64, u64)>, usize, (bool, u64, u64)));
        black_box(VecDeque::<(bool, u64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(bool, u64, u64)>, usize, (bool, u64, u64)) -> &'a mut (bool, u64, u64));
        black_box(push::<(bool, u64, u64)> as fn(&mut VecDeque<(bool, u64, u64)>, (bool, u64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u32, u32)>::insert as fn(&mut VecDeque<(u32, u32, u32)>, usize, (u32, u32, u32)));
        black_box(VecDeque::<(u32, u32, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u32, u32)>, usize, (u32, u32, u32)) -> &'a mut (u32, u32, u32));
        black_box(push::<(u32, u32, u32)> as fn(&mut VecDeque<(u32, u32, u32)>, (u32, u32, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, u16, u32)>::insert as fn(&mut VecDeque<(u16, u16, u32)>, usize, (u16, u16, u32)));
        black_box(VecDeque::<(u16, u16, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, u16, u32)>, usize, (u16, u16, u32)) -> &'a mut (u16, u16, u32));
        black_box(push::<(u16, u16, u32)> as fn(&mut VecDeque<(u16, u16, u32)>, (u16, u16, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u16, u16)>::insert as fn(&mut VecDeque<(u32, u16, u16)>, usize, (u32, u16, u16)));
        black_box(VecDeque::<(u32, u16, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u16, u16)>, usize, (u32, u16, u16)) -> &'a mut (u32, u16, u16));
        black_box(push::<(u32, u16, u16)> as fn(&mut VecDeque<(u32, u16, u16)>, (u32, u16, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, u8, u16)>::insert as fn(&mut VecDeque<(u8, u8, u16)>, usize, (u8, u8, u16)));
        black_box(VecDeque::<(u8, u8, u16)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, u8, u16)>, usize, (u8, u8, u16)) -> &'a mut (u8, u8, u16));
        black_box(push::<(u8, u8, u16)> as fn(&mut VecDeque<(u8, u8, u16)>, (u8, u8, u16)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u8, u32)>::insert as fn(&mut VecDeque<(u8, u32)>, usize, (u8, u32)));
        black_box(VecDeque::<(u8, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u8, u32)>, usize, (u8, u32)) -> &'a mut (u8, u32));
        black_box(push::<(u8, u32)> as fn(&mut VecDeque<(u8, u32)>, (u8, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u32, u8)>::insert as fn(&mut VecDeque<(u32, u8)>, usize, (u32, u8)));
        black_box(VecDeque::<(u32, u8)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u32, u8)>, usize, (u32, u8)) -> &'a mut (u32, u8));
        black_box(push::<(u32, u8)> as fn(&mut VecDeque<(u32, u8)>, (u32, u8)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u16, u32)>::insert as fn(&mut VecDeque<(u16, u32)>, usize, (u16, u32)));
        black_box(VecDeque::<(u16, u32)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u16, u32)>, usize, (u16, u32)) -> &'a mut (u16, u32));
        black_box(push::<(u16, u32)> as fn(&mut VecDeque<(u16, u32)>, (u16, u32)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<u8>>::insert as fn(&mut VecDeque<Option<u8>>, usize, Option<u8>));
        black_box(VecDeque::<Option<u8>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<u8>>, usize, Option<u8>) -> &'a mut Option<u8>);
        black_box(push::<Option<u8>> as fn(&mut VecDeque<Option<u8>>, Option<u8>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<u16>>::insert as fn(&mut VecDeque<Option<u16>>, usize, Option<u16>));
        black_box(VecDeque::<Option<u16>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<u16>>, usize, Option<u16>) -> &'a mut Option<u16>);
        black_box(push::<Option<u16>> as fn(&mut VecDeque<Option<u16>>, Option<u16>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<u32>>::insert as fn(&mut VecDeque<Option<u32>>, usize, Option<u32>));
        black_box(VecDeque::<Option<u32>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<u32>>, usize, Option<u32>) -> &'a mut Option<u32>);
        black_box(push::<Option<u32>> as fn(&mut VecDeque<Option<u32>>, Option<u32>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<u64>>::insert as fn(&mut VecDeque<Option<u64>>, usize, Option<u64>));
        black_box(VecDeque::<Option<u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<u64>>, usize, Option<u64>) -> &'a mut Option<u64>);
        black_box(push::<Option<u64>> as fn(&mut VecDeque<Option<u64>>, Option<u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<f64>>::insert as fn(&mut VecDeque<Option<f64>>, usize, Option<f64>));
        black_box(VecDeque::<Option<f64>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<f64>>, usize, Option<f64>) -> &'a mut Option<f64>);
        black_box(push::<Option<f64>> as fn(&mut VecDeque<Option<f64>>, Option<f64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<f32>>::insert as fn(&mut VecDeque<Option<f32>>, usize, Option<f32>));
        black_box(VecDeque::<Option<f32>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<f32>>, usize, Option<f32>) -> &'a mut Option<f32>);
        black_box(push::<Option<f32>> as fn(&mut VecDeque<Option<f32>>, Option<f32>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<char>>::insert as fn(&mut VecDeque<Option<char>>, usize, Option<char>));
        black_box(VecDeque::<Option<char>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<char>>, usize, Option<char>) -> &'a mut Option<char>);
        black_box(push::<Option<char>> as fn(&mut VecDeque<Option<char>>, Option<char>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<bool>>::insert as fn(&mut VecDeque<Option<bool>>, usize, Option<bool>));
        black_box(VecDeque::<Option<bool>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<bool>>, usize, Option<bool>) -> &'a mut Option<bool>);
        black_box(push::<Option<bool>> as fn(&mut VecDeque<Option<bool>>, Option<bool>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<(u64, u64)>>::insert as fn(&mut VecDeque<Option<(u64, u64)>>, usize, Option<(u64, u64)>));
        black_box(VecDeque::<Option<(u64, u64)>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<(u64, u64)>>, usize, Option<(u64, u64)>) -> &'a mut Option<(u64, u64)>);
        black_box(push::<Option<(u64, u64)>> as fn(&mut VecDeque<Option<(u64, u64)>>, Option<(u64, u64)>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<std::num::NonZeroU64>>::insert as fn(&mut VecDeque<Option<std::num::NonZeroU64>>, usize, Option<std::num::NonZeroU64>));
        black_box(VecDeque::<Option<std::num::NonZeroU64>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<std::num::NonZeroU64>>, usize, Option<std::num::NonZeroU64>) -> &'a mut Option<std::num::NonZeroU64>);
        black_box(push::<Option<std::num::NonZeroU64>> as fn(&mut VecDeque<Option<std::num::NonZeroU64>>, Option<std::num::NonZeroU64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<std::num::NonZeroU32>>::insert as fn(&mut VecDeque<Option<std::num::NonZeroU32>>, usize, Option<std::num::NonZeroU32>));
        black_box(VecDeque::<Option<std::num::NonZeroU32>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<std::num::NonZeroU32>>, usize, Option<std::num::NonZeroU32>) -> &'a mut Option<std::num::NonZeroU32>);
        black_box(push::<Option<std::num::NonZeroU32>> as fn(&mut VecDeque<Option<std::num::NonZeroU32>>, Option<std::num::NonZeroU32>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Result<u64, u64>>::insert as fn(&mut VecDeque<Result<u64, u64>>, usize, Result<u64, u64>));
        black_box(VecDeque::<Result<u64, u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<Result<u64, u64>>, usize, Result<u64, u64>) -> &'a mut Result<u64, u64>);
        black_box(push::<Result<u64, u64>> as fn(&mut VecDeque<Result<u64, u64>>, Result<u64, u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Result<u32, u32>>::insert as fn(&mut VecDeque<Result<u32, u32>>, usize, Result<u32, u32>));
        black_box(VecDeque::<Result<u32, u32>>::insert_mut as for<'a> fn(&'a mut VecDeque<Result<u32, u32>>, usize, Result<u32, u32>) -> &'a mut Result<u32, u32>);
        black_box(push::<Result<u32, u32>> as fn(&mut VecDeque<Result<u32, u32>>, Result<u32, u32>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Result<u64, u8>>::insert as fn(&mut VecDeque<Result<u64, u8>>, usize, Result<u64, u8>));
        black_box(VecDeque::<Result<u64, u8>>::insert_mut as for<'a> fn(&'a mut VecDeque<Result<u64, u8>>, usize, Result<u64, u8>) -> &'a mut Result<u64, u8>);
        black_box(push::<Result<u64, u8>> as fn(&mut VecDeque<Result<u64, u8>>, Result<u64, u8>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<[u8; 32]>>::insert as fn(&mut VecDeque<Option<[u8; 32]>>, usize, Option<[u8; 32]>));
        black_box(VecDeque::<Option<[u8; 32]>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<[u8; 32]>>, usize, Option<[u8; 32]>) -> &'a mut Option<[u8; 32]>);
        black_box(push::<Option<[u8; 32]>> as fn(&mut VecDeque<Option<[u8; 32]>>, Option<[u8; 32]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<[u8; 20]>>::insert as fn(&mut VecDeque<Option<[u8; 20]>>, usize, Option<[u8; 20]>));
        black_box(VecDeque::<Option<[u8; 20]>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<[u8; 20]>>, usize, Option<[u8; 20]>) -> &'a mut Option<[u8; 20]>);
        black_box(push::<Option<[u8; 20]>> as fn(&mut VecDeque<Option<[u8; 20]>>, Option<[u8; 20]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<[u64; 4]>>::insert as fn(&mut VecDeque<Option<[u64; 4]>>, usize, Option<[u64; 4]>));
        black_box(VecDeque::<Option<[u64; 4]>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<[u64; 4]>>, usize, Option<[u64; 4]>) -> &'a mut Option<[u64; 4]>);
        black_box(push::<Option<[u64; 4]>> as fn(&mut VecDeque<Option<[u64; 4]>>, Option<[u64; 4]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::time::Duration>::insert as fn(&mut VecDeque<std::time::Duration>, usize, std::time::Duration));
        black_box(VecDeque::<std::time::Duration>::insert_mut as for<'a> fn(&'a mut VecDeque<std::time::Duration>, usize, std::time::Duration) -> &'a mut std::time::Duration);
        black_box(push::<std::time::Duration> as fn(&mut VecDeque<std::time::Duration>, std::time::Duration));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::time::Instant>::insert as fn(&mut VecDeque<std::time::Instant>, usize, std::time::Instant));
        black_box(VecDeque::<std::time::Instant>::insert_mut as for<'a> fn(&'a mut VecDeque<std::time::Instant>, usize, std::time::Instant) -> &'a mut std::time::Instant);
        black_box(push::<std::time::Instant> as fn(&mut VecDeque<std::time::Instant>, std::time::Instant));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::net::IpAddr>::insert as fn(&mut VecDeque<std::net::IpAddr>, usize, std::net::IpAddr));
        black_box(VecDeque::<std::net::IpAddr>::insert_mut as for<'a> fn(&'a mut VecDeque<std::net::IpAddr>, usize, std::net::IpAddr) -> &'a mut std::net::IpAddr);
        black_box(push::<std::net::IpAddr> as fn(&mut VecDeque<std::net::IpAddr>, std::net::IpAddr));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::net::SocketAddr>::insert as fn(&mut VecDeque<std::net::SocketAddr>, usize, std::net::SocketAddr));
        black_box(VecDeque::<std::net::SocketAddr>::insert_mut as for<'a> fn(&'a mut VecDeque<std::net::SocketAddr>, usize, std::net::SocketAddr) -> &'a mut std::net::SocketAddr);
        black_box(push::<std::net::SocketAddr> as fn(&mut VecDeque<std::net::SocketAddr>, std::net::SocketAddr));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::cmp::Ordering>::insert as fn(&mut VecDeque<std::cmp::Ordering>, usize, std::cmp::Ordering));
        black_box(VecDeque::<std::cmp::Ordering>::insert_mut as for<'a> fn(&'a mut VecDeque<std::cmp::Ordering>, usize, std::cmp::Ordering) -> &'a mut std::cmp::Ordering);
        black_box(push::<std::cmp::Ordering> as fn(&mut VecDeque<std::cmp::Ordering>, std::cmp::Ordering));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<String>::insert as fn(&mut VecDeque<String>, usize, String));
        black_box(VecDeque::<String>::insert_mut as for<'a> fn(&'a mut VecDeque<String>, usize, String) -> &'a mut String);
        black_box(push::<String> as fn(&mut VecDeque<String>, String));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Vec<u8>>::insert as fn(&mut VecDeque<Vec<u8>>, usize, Vec<u8>));
        black_box(VecDeque::<Vec<u8>>::insert_mut as for<'a> fn(&'a mut VecDeque<Vec<u8>>, usize, Vec<u8>) -> &'a mut Vec<u8>);
        black_box(push::<Vec<u8>> as fn(&mut VecDeque<Vec<u8>>, Vec<u8>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Vec<u64>>::insert as fn(&mut VecDeque<Vec<u64>>, usize, Vec<u64>));
        black_box(VecDeque::<Vec<u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<Vec<u64>>, usize, Vec<u64>) -> &'a mut Vec<u64>);
        black_box(push::<Vec<u64>> as fn(&mut VecDeque<Vec<u64>>, Vec<u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Box<str>>::insert as fn(&mut VecDeque<Box<str>>, usize, Box<str>));
        black_box(VecDeque::<Box<str>>::insert_mut as for<'a> fn(&'a mut VecDeque<Box<str>>, usize, Box<str>) -> &'a mut Box<str>);
        black_box(push::<Box<str>> as fn(&mut VecDeque<Box<str>>, Box<str>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Box<[u8]>>::insert as fn(&mut VecDeque<Box<[u8]>>, usize, Box<[u8]>));
        black_box(VecDeque::<Box<[u8]>>::insert_mut as for<'a> fn(&'a mut VecDeque<Box<[u8]>>, usize, Box<[u8]>) -> &'a mut Box<[u8]>);
        black_box(push::<Box<[u8]>> as fn(&mut VecDeque<Box<[u8]>>, Box<[u8]>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Box<u64>>::insert as fn(&mut VecDeque<Box<u64>>, usize, Box<u64>));
        black_box(VecDeque::<Box<u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<Box<u64>>, usize, Box<u64>) -> &'a mut Box<u64>);
        black_box(push::<Box<u64>> as fn(&mut VecDeque<Box<u64>>, Box<u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::sync::Arc<str>>::insert as fn(&mut VecDeque<std::sync::Arc<str>>, usize, std::sync::Arc<str>));
        black_box(VecDeque::<std::sync::Arc<str>>::insert_mut as for<'a> fn(&'a mut VecDeque<std::sync::Arc<str>>, usize, std::sync::Arc<str>) -> &'a mut std::sync::Arc<str>);
        black_box(push::<std::sync::Arc<str>> as fn(&mut VecDeque<std::sync::Arc<str>>, std::sync::Arc<str>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::sync::Arc<u64>>::insert as fn(&mut VecDeque<std::sync::Arc<u64>>, usize, std::sync::Arc<u64>));
        black_box(VecDeque::<std::sync::Arc<u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<std::sync::Arc<u64>>, usize, std::sync::Arc<u64>) -> &'a mut std::sync::Arc<u64>);
        black_box(push::<std::sync::Arc<u64>> as fn(&mut VecDeque<std::sync::Arc<u64>>, std::sync::Arc<u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::rc::Rc<u64>>::insert as fn(&mut VecDeque<std::rc::Rc<u64>>, usize, std::rc::Rc<u64>));
        black_box(VecDeque::<std::rc::Rc<u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<std::rc::Rc<u64>>, usize, std::rc::Rc<u64>) -> &'a mut std::rc::Rc<u64>);
        black_box(push::<std::rc::Rc<u64>> as fn(&mut VecDeque<std::rc::Rc<u64>>, std::rc::Rc<u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<String>>::insert as fn(&mut VecDeque<Option<String>>, usize, Option<String>));
        black_box(VecDeque::<Option<String>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<String>>, usize, Option<String>) -> &'a mut Option<String>);
        black_box(push::<Option<String>> as fn(&mut VecDeque<Option<String>>, Option<String>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<Vec<u8>>>::insert as fn(&mut VecDeque<Option<Vec<u8>>>, usize, Option<Vec<u8>>));
        black_box(VecDeque::<Option<Vec<u8>>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<Vec<u8>>>, usize, Option<Vec<u8>>) -> &'a mut Option<Vec<u8>>);
        black_box(push::<Option<Vec<u8>>> as fn(&mut VecDeque<Option<Vec<u8>>>, Option<Vec<u8>>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<Box<u64>>>::insert as fn(&mut VecDeque<Option<Box<u64>>>, usize, Option<Box<u64>>));
        black_box(VecDeque::<Option<Box<u64>>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<Box<u64>>>, usize, Option<Box<u64>>) -> &'a mut Option<Box<u64>>);
        black_box(push::<Option<Box<u64>>> as fn(&mut VecDeque<Option<Box<u64>>>, Option<Box<u64>>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(String, u64)>::insert as fn(&mut VecDeque<(String, u64)>, usize, (String, u64)));
        black_box(VecDeque::<(String, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(String, u64)>, usize, (String, u64)) -> &'a mut (String, u64));
        black_box(push::<(String, u64)> as fn(&mut VecDeque<(String, u64)>, (String, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, String)>::insert as fn(&mut VecDeque<(u64, String)>, usize, (u64, String)));
        black_box(VecDeque::<(u64, String)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, String)>, usize, (u64, String)) -> &'a mut (u64, String));
        black_box(push::<(u64, String)> as fn(&mut VecDeque<(u64, String)>, (u64, String)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(Vec<u8>, u64)>::insert as fn(&mut VecDeque<(Vec<u8>, u64)>, usize, (Vec<u8>, u64)));
        black_box(VecDeque::<(Vec<u8>, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(Vec<u8>, u64)>, usize, (Vec<u8>, u64)) -> &'a mut (Vec<u8>, u64));
        black_box(push::<(Vec<u8>, u64)> as fn(&mut VecDeque<(Vec<u8>, u64)>, (Vec<u8>, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, Vec<u8>)>::insert as fn(&mut VecDeque<(u64, Vec<u8>)>, usize, (u64, Vec<u8>)));
        black_box(VecDeque::<(u64, Vec<u8>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, Vec<u8>)>, usize, (u64, Vec<u8>)) -> &'a mut (u64, Vec<u8>));
        black_box(push::<(u64, Vec<u8>)> as fn(&mut VecDeque<(u64, Vec<u8>)>, (u64, Vec<u8>)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(String, String)>::insert as fn(&mut VecDeque<(String, String)>, usize, (String, String)));
        black_box(VecDeque::<(String, String)>::insert_mut as for<'a> fn(&'a mut VecDeque<(String, String)>, usize, (String, String)) -> &'a mut (String, String));
        black_box(push::<(String, String)> as fn(&mut VecDeque<(String, String)>, (String, String)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(std::sync::Arc<u64>, u64)>::insert as fn(&mut VecDeque<(std::sync::Arc<u64>, u64)>, usize, (std::sync::Arc<u64>, u64)));
        black_box(VecDeque::<(std::sync::Arc<u64>, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(std::sync::Arc<u64>, u64)>, usize, (std::sync::Arc<u64>, u64)) -> &'a mut (std::sync::Arc<u64>, u64));
        black_box(push::<(std::sync::Arc<u64>, u64)> as fn(&mut VecDeque<(std::sync::Arc<u64>, u64)>, (std::sync::Arc<u64>, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, std::sync::Arc<u64>)>::insert as fn(&mut VecDeque<(u64, std::sync::Arc<u64>)>, usize, (u64, std::sync::Arc<u64>)));
        black_box(VecDeque::<(u64, std::sync::Arc<u64>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, std::sync::Arc<u64>)>, usize, (u64, std::sync::Arc<u64>)) -> &'a mut (u64, std::sync::Arc<u64>));
        black_box(push::<(u64, std::sync::Arc<u64>)> as fn(&mut VecDeque<(u64, std::sync::Arc<u64>)>, (u64, std::sync::Arc<u64>)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::collections::BTreeMap<u64, u64>>::insert as fn(&mut VecDeque<std::collections::BTreeMap<u64, u64>>, usize, std::collections::BTreeMap<u64, u64>));
        black_box(VecDeque::<std::collections::BTreeMap<u64, u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<std::collections::BTreeMap<u64, u64>>, usize, std::collections::BTreeMap<u64, u64>) -> &'a mut std::collections::BTreeMap<u64, u64>);
        black_box(push::<std::collections::BTreeMap<u64, u64>> as fn(&mut VecDeque<std::collections::BTreeMap<u64, u64>>, std::collections::BTreeMap<u64, u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::collections::VecDeque<u64>>::insert as fn(&mut VecDeque<std::collections::VecDeque<u64>>, usize, std::collections::VecDeque<u64>));
        black_box(VecDeque::<std::collections::VecDeque<u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<std::collections::VecDeque<u64>>, usize, std::collections::VecDeque<u64>) -> &'a mut std::collections::VecDeque<u64>);
        black_box(push::<std::collections::VecDeque<u64>> as fn(&mut VecDeque<std::collections::VecDeque<u64>>, std::collections::VecDeque<u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::collections::HashMap<u64, u64>>::insert as fn(&mut VecDeque<std::collections::HashMap<u64, u64>>, usize, std::collections::HashMap<u64, u64>));
        black_box(VecDeque::<std::collections::HashMap<u64, u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<std::collections::HashMap<u64, u64>>, usize, std::collections::HashMap<u64, u64>) -> &'a mut std::collections::HashMap<u64, u64>);
        black_box(push::<std::collections::HashMap<u64, u64>> as fn(&mut VecDeque<std::collections::HashMap<u64, u64>>, std::collections::HashMap<u64, u64>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(Box<str>, u64)>::insert as fn(&mut VecDeque<(Box<str>, u64)>, usize, (Box<str>, u64)));
        black_box(VecDeque::<(Box<str>, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(Box<str>, u64)>, usize, (Box<str>, u64)) -> &'a mut (Box<str>, u64));
        black_box(push::<(Box<str>, u64)> as fn(&mut VecDeque<(Box<str>, u64)>, (Box<str>, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, Box<str>)>::insert as fn(&mut VecDeque<(u64, Box<str>)>, usize, (u64, Box<str>)));
        black_box(VecDeque::<(u64, Box<str>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, Box<str>)>, usize, (u64, Box<str>)) -> &'a mut (u64, Box<str>));
        black_box(push::<(u64, Box<str>)> as fn(&mut VecDeque<(u64, Box<str>)>, (u64, Box<str>)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Option<std::sync::Arc<u64>>>::insert as fn(&mut VecDeque<Option<std::sync::Arc<u64>>>, usize, Option<std::sync::Arc<u64>>));
        black_box(VecDeque::<Option<std::sync::Arc<u64>>>::insert_mut as for<'a> fn(&'a mut VecDeque<Option<std::sync::Arc<u64>>>, usize, Option<std::sync::Arc<u64>>) -> &'a mut Option<std::sync::Arc<u64>>);
        black_box(push::<Option<std::sync::Arc<u64>>> as fn(&mut VecDeque<Option<std::sync::Arc<u64>>>, Option<std::sync::Arc<u64>>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(String, Vec<u8>)>::insert as fn(&mut VecDeque<(String, Vec<u8>)>, usize, (String, Vec<u8>)));
        black_box(VecDeque::<(String, Vec<u8>)>::insert_mut as for<'a> fn(&'a mut VecDeque<(String, Vec<u8>)>, usize, (String, Vec<u8>)) -> &'a mut (String, Vec<u8>));
        black_box(push::<(String, Vec<u8>)> as fn(&mut VecDeque<(String, Vec<u8>)>, (String, Vec<u8>)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(u64, u64, String)>::insert as fn(&mut VecDeque<(u64, u64, String)>, usize, (u64, u64, String)));
        black_box(VecDeque::<(u64, u64, String)>::insert_mut as for<'a> fn(&'a mut VecDeque<(u64, u64, String)>, usize, (u64, u64, String)) -> &'a mut (u64, u64, String));
        black_box(push::<(u64, u64, String)> as fn(&mut VecDeque<(u64, u64, String)>, (u64, u64, String)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<(String, u64, u64)>::insert as fn(&mut VecDeque<(String, u64, u64)>, usize, (String, u64, u64)));
        black_box(VecDeque::<(String, u64, u64)>::insert_mut as for<'a> fn(&'a mut VecDeque<(String, u64, u64)>, usize, (String, u64, u64)) -> &'a mut (String, u64, u64));
        black_box(push::<(String, u64, u64)> as fn(&mut VecDeque<(String, u64, u64)>, (String, u64, u64)));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<Box<dyn std::any::Any + Send>>::insert as fn(&mut VecDeque<Box<dyn std::any::Any + Send>>, usize, Box<dyn std::any::Any + Send>));
        black_box(VecDeque::<Box<dyn std::any::Any + Send>>::insert_mut as for<'a> fn(&'a mut VecDeque<Box<dyn std::any::Any + Send>>, usize, Box<dyn std::any::Any + Send>) -> &'a mut Box<dyn std::any::Any + Send>);
        black_box(push::<Box<dyn std::any::Any + Send>> as fn(&mut VecDeque<Box<dyn std::any::Any + Send>>, Box<dyn std::any::Any + Send>));
        acc ^= black_box(n);
    }
    {
        black_box(VecDeque::<std::sync::mpsc::Sender<u64>>::insert as fn(&mut VecDeque<std::sync::mpsc::Sender<u64>>, usize, std::sync::mpsc::Sender<u64>));
        black_box(VecDeque::<std::sync::mpsc::Sender<u64>>::insert_mut as for<'a> fn(&'a mut VecDeque<std::sync::mpsc::Sender<u64>>, usize, std::sync::mpsc::Sender<u64>) -> &'a mut std::sync::mpsc::Sender<u64>);
        black_box(push::<std::sync::mpsc::Sender<u64>> as fn(&mut VecDeque<std::sync::mpsc::Sender<u64>>, std::sync::mpsc::Sender<u64>));
        acc ^= black_box(n);
    }
    acc
}
