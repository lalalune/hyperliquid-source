//! Minimal layout stand-ins reproducing node #115 `L1Map::insert` (direct-match form)
//! and associated Rust 1.95.0 `alloc` collection specializations.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod l1_map;
use l1_map::L1Map;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::num::NonZeroU64;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

#[derive(Clone, Copy)]
pub struct Words<const N: usize>([u64; N]);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Pair<A, B>(A, B);

/// Two-variant 16-byte ordered enum key (`u8` tag + `u8` payload; second variant adds `u64`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key16U8 {
    A(u8),
    B(u8, u64),
}

/// Non-Copy value stand-in with an out-of-line destructor.
#[repr(C)]
pub struct OpaqueDrop<const N: usize>([u64; N]);
impl<const N: usize> Drop for OpaqueDrop<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RmK<T>(pub T);

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AltK<T>(pub T);

// First-party `L1Map::insert_direct` winners + their `alloc` specializations:
pub fn d_k16_ow4(m: &mut L1Map<Key16U8, Option<Words<4>>>, k: Key16U8, v: Option<Words<4>>) -> Option<Option<Words<4>>> { m.insert_direct(k, v) }
pub fn d_k16_nz64(m: &mut L1Map<Key16U8, NonZeroU64>, k: Key16U8, v: NonZeroU64) -> Option<NonZeroU64> { m.insert_direct(k, v) }
pub fn d_k16_u64(m: &mut L1Map<Key16U8, u64>, k: Key16U8, v: u64) -> Option<u64> { m.insert_direct(k, v) }
pub fn d_k16_f64(m: &mut L1Map<Key16U8, f64>, k: Key16U8, v: f64) -> Option<f64> { m.insert_direct(k, v) }
pub fn d_k16_bool(m: &mut L1Map<Key16U8, bool>, k: Key16U8, v: bool) -> Option<bool> { m.insert_direct(k, v) }
pub fn d_k16_w5(m: &mut L1Map<Key16U8, Words<5>>, k: Key16U8, v: Words<5>) -> Option<Words<5>> { m.insert_direct(k, v) }
pub fn d_k16_bm(m: &mut L1Map<Key16U8, BTreeMap<u64, u64>>, k: Key16U8, v: BTreeMap<u64, u64>) -> Option<BTreeMap<u64, u64>> { m.insert_direct(k, v) }
pub fn d_k16_bs(m: &mut L1Map<Key16U8, BTreeSet<u64>>, k: Key16U8, v: BTreeSet<u64>) -> Option<BTreeSet<u64>> { m.insert_direct(k, v) }
pub fn d_k16_l1(m: &mut L1Map<Key16U8, L1Map<u64, u64>>, k: Key16U8, v: L1Map<u64, u64>) -> Option<L1Map<u64, u64>> { m.insert_direct(k, v) }
pub fn d_k16_m2(m: &mut L1Map<Key16U8, (L1Map<u64, u64>, L1Map<u64, u64>)>, k: Key16U8, v: (L1Map<u64, u64>, L1Map<u64, u64>)) -> Option<(L1Map<u64, u64>, L1Map<u64, u64>)> { m.insert_direct(k, v) }
pub fn d_k16_m3(m: &mut L1Map<Key16U8, (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>)>, k: Key16U8, v: (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>)) -> Option<(L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>)> { m.insert_direct(k, v) }
pub fn d_i32_w3b(m: &mut L1Map<i32, (Words<3>, bool)>, k: i32, v: (Words<3>, bool)) -> Option<(Words<3>, bool)> { m.insert_direct(k, v) }
pub fn d_i32_t16(m: &mut L1Map<i32, Pair<u64, bool>>, k: i32, v: Pair<u64, bool>) -> Option<Pair<u64, bool>> { m.insert_direct(k, v) }
pub fn d_i32_w3(m: &mut L1Map<i32, Words<3>>, k: i32, v: Words<3>) -> Option<Words<3>> { m.insert_direct(k, v) }
pub fn d_i32_ow5(m: &mut L1Map<i32, Option<Words<5>>>, k: i32, v: Option<Words<5>>) -> Option<Option<Words<5>>> { m.insert_direct(k, v) }
pub fn d_i32_v64(m: &mut L1Map<i32, Vec<u64>>, k: i32, v: Vec<u64>) -> Option<Vec<u64>> { m.insert_direct(k, v) }
pub fn d_str_b20(m: &mut L1Map<String, Bytes<20>>, k: String, v: Bytes<20>) -> Option<Bytes<20>> { m.insert_direct(k, v) }
pub fn d_str_od9(m: &mut L1Map<String, OpaqueDrop<9>>, k: String, v: OpaqueDrop<9>) -> Option<OpaqueDrop<9>> { m.insert_direct(k, v) }
pub fn d_u64_od21(m: &mut L1Map<u64, OpaqueDrop<21>>, k: u64, v: OpaqueDrop<21>) -> Option<OpaqueDrop<21>> { m.insert_direct(k, v) }
pub fn d_u64_od27(m: &mut L1Map<u64, OpaqueDrop<27>>, k: u64, v: OpaqueDrop<27>) -> Option<OpaqueDrop<27>> { m.insert_direct(k, v) }
pub fn d_a20_od21(m: &mut L1Map<AltK<u64>, OpaqueDrop<21>>, k: AltK<u64>, v: OpaqueDrop<21>) -> Option<OpaqueDrop<21>> { m.insert(k, v) }
pub fn d_k16_od21(m: &mut L1Map<AltK<Key16U8>, Option<Words<4>>>, k: AltK<Key16U8>, v: Option<Words<4>>) -> Option<Option<Words<4>>> { m.insert(k, v) }
pub fn d_k16_v8(m: &mut L1Map<Key16U8, Vec<u8>>, k: Key16U8, v: Vec<u8>) -> Option<Vec<u8>> { m.insert_direct(k, v) }
pub fn d_k16_v64(m: &mut L1Map<Key16U8, Vec<u64>>, k: Key16U8, v: Vec<u64>) -> Option<Vec<u64>> { m.insert_direct(k, v) }
pub fn d_k16_str(m: &mut L1Map<Key16U8, String>, k: Key16U8, v: String) -> Option<String> { m.insert_direct(k, v) }
pub fn d_k16_b20(m: &mut L1Map<Key16U8, Bytes<20>>, k: Key16U8, v: Bytes<20>) -> Option<Bytes<20>> { m.insert_direct(k, v) }
pub fn d_k16_w2(m: &mut L1Map<Key16U8, Words<2>>, k: Key16U8, v: Words<2>) -> Option<Words<2>> { m.insert_direct(k, v) }
pub fn d_k16_w3(m: &mut L1Map<Key16U8, Words<3>>, k: Key16U8, v: Words<3>) -> Option<Words<3>> { m.insert_direct(k, v) }
pub fn d_k16_w4(m: &mut L1Map<Key16U8, Words<4>>, k: Key16U8, v: Words<4>) -> Option<Words<4>> { m.insert_direct(k, v) }
pub fn d_k16_w6(m: &mut L1Map<Key16U8, Words<6>>, k: Key16U8, v: Words<6>) -> Option<Words<6>> { m.insert_direct(k, v) }
pub fn d_k16_w8(m: &mut L1Map<Key16U8, Words<8>>, k: Key16U8, v: Words<8>) -> Option<Words<8>> { m.insert_direct(k, v) }
pub fn d_k16_w9(m: &mut L1Map<Key16U8, Words<9>>, k: Key16U8, v: Words<9>) -> Option<Words<9>> { m.insert_direct(k, v) }
pub fn d_p3232_u64(m: &mut L1Map<(u32, u32), u64>, k: (u32, u32), v: u64) -> Option<u64> { m.insert_direct(k, v) }
pub fn d_p6432_u64(m: &mut L1Map<(u64, u32), u64>, k: (u64, u32), v: u64) -> Option<u64> { m.insert_direct(k, v) }
pub fn d_pa2032_u64(m: &mut L1Map<(Bytes<20>, u32), u64>, k: (Bytes<20>, u32), v: u64) -> Option<u64> { m.insert_direct(k, v) }
pub fn d_pa20i32_u64(m: &mut L1Map<(Bytes<20>, i32), u64>, k: (Bytes<20>, i32), v: u64) -> Option<u64> { m.insert_direct(k, v) }
pub fn rm_k16_ow4(m: &mut L1Map<RmK<Key16U8>, Option<Words<4>>>, k: &RmK<Key16U8>) -> Option<Option<Words<4>>> { m.remove(k) }
pub fn rm_i32_w3b(m: &mut L1Map<RmK<i32>, (Words<3>, bool)>, k: &RmK<i32>) -> Option<(Words<3>, bool)> { m.remove(k) }
pub fn rm_i32_t16(m: &mut L1Map<RmK<i32>, Pair<u64, bool>>, k: &RmK<i32>) -> Option<Pair<u64, bool>> { m.remove(k) }


#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key16U8Rev { A(u8, u64), B(u8) }
pub fn d_k16rev_ow4(m: &mut L1Map<Key16U8Rev, Option<Words<4>>>, k: Key16U8Rev, v: Option<Words<4>>) -> Option<Option<Words<4>>> { m.insert(k, v) }
pub fn d_u64_od9(m: &mut L1Map<u64, OpaqueDrop<9>>, k: u64, v: OpaqueDrop<9>) -> Option<OpaqueDrop<9>> { m.insert(k, v) }
pub fn d_u64_od13(m: &mut L1Map<u64, OpaqueDrop<13>>, k: u64, v: OpaqueDrop<13>) -> Option<OpaqueDrop<13>> { m.insert(k, v) }
pub fn d_u64_od15(m: &mut L1Map<u64, OpaqueDrop<15>>, k: u64, v: OpaqueDrop<15>) -> Option<OpaqueDrop<15>> { m.insert(k, v) }
pub fn d_a20_od9(m: &mut L1Map<Bytes<20>, OpaqueDrop<9>>, k: Bytes<20>, v: OpaqueDrop<9>) -> Option<OpaqueDrop<9>> { m.insert(k, v) }
pub fn d_a20_od13(m: &mut L1Map<Bytes<20>, OpaqueDrop<13>>, k: Bytes<20>, v: OpaqueDrop<13>) -> Option<OpaqueDrop<13>> { m.insert(k, v) }

fn main() {
    black_box(d_k16rev_ow4 as *const ());
    black_box(d_u64_od9 as *const ());
    black_box(d_u64_od13 as *const ());
    black_box(d_u64_od15 as *const ());
    black_box(d_a20_od9 as *const ());
    black_box(d_a20_od13 as *const ());

    black_box(d_k16_ow4 as *const ());
    black_box(d_k16_nz64 as *const ());
    black_box(d_k16_u64 as *const ());
    black_box(d_k16_f64 as *const ());
    black_box(d_k16_bool as *const ());
    black_box(d_k16_w5 as *const ());
    black_box(d_k16_bm as *const ());
    black_box(d_k16_bs as *const ());
    black_box(d_k16_l1 as *const ());
    black_box(d_k16_m2 as *const ());
    black_box(d_k16_m3 as *const ());
    black_box(d_i32_w3b as *const ());
    black_box(d_i32_t16 as *const ());
    black_box(d_i32_w3 as *const ());
    black_box(d_i32_ow5 as *const ());
    black_box(d_i32_v64 as *const ());
    black_box(d_str_b20 as *const ());
    black_box(d_str_od9 as *const ());
    black_box(d_u64_od21 as *const ());
    black_box(d_u64_od27 as *const ());
    black_box(d_a20_od21 as *const ());
    black_box(d_k16_od21 as *const ());
    black_box(d_k16_v8 as *const ());
    black_box(d_k16_v64 as *const ());
    black_box(d_k16_str as *const ());
    black_box(d_k16_b20 as *const ());
    black_box(d_k16_w2 as *const ());
    black_box(d_k16_w3 as *const ());
    black_box(d_k16_w4 as *const ());
    black_box(d_k16_w6 as *const ());
    black_box(d_k16_w8 as *const ());
    black_box(d_k16_w9 as *const ());
    black_box(d_p3232_u64 as *const ());
    black_box(d_p6432_u64 as *const ());
    black_box(d_pa2032_u64 as *const ());
    black_box(d_pa20i32_u64 as *const ());
    black_box(rm_k16_ow4 as *const ());
    black_box(rm_i32_w3b as *const ());
    black_box(rm_i32_t16 as *const ());
}
