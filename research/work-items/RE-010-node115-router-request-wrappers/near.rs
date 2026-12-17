//! Direct callees. Only their call boundary is compared.
use crate::types::*;
use std::hint::black_box as b;
#[inline(never)] pub fn reserve_inner<const T: bool>(s: &mut State, u: &Key, a: u64, r: &[u64; 4]) -> Check { b((T, s, u, a, r)); b(Ok(())) }
#[inline(never)] pub fn copy_global<const T: bool>(v: &Global) -> [u64; 30] { b((T, v)); b([0; 30]) }
#[inline(never)] pub fn vote_inner<const T: bool>(s: &mut State, u: &Key, mut v: [u64; 30]) -> Result<u8, Error> { b((T, s, u, &mut v)); b(Ok(1)) }
#[inline(never)] pub fn distribute_inner<const T: bool>(s: &mut State, u: &Key, mut k: Key, a: u64) -> Check { b((T, s, u, &mut k, a, 1)); b(Ok(())) }
#[inline(never)] pub fn delegate_inner<const T: bool>(s: &mut State, u: &Key, mut k: Key, a: u64, f: bool) -> Check { b((T, s, u, &mut k, a, f)); b(Ok(())) }
#[inline(never)] pub fn link_start<const T: bool>(s: &mut State, mut p: Pair) -> Check { b((T, s, &mut p)); b(Ok(())) }
#[inline(never)] pub fn stream_inner<const T: bool>(s: &mut State, mut u: Key, n: String) -> Check { b((T, s, &mut u, n)); b(Ok(())) }
