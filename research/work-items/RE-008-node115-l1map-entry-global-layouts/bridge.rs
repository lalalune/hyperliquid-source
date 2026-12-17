// MIT. Upstream crate for RE-008-node115-l1map-entry-global-layouts: instantiates the same BTreeMap::from_iter so
// the downstream build reuses its driftsort_main through the GOT (see README.md).
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};

#[inline(never)]
pub fn up(v: VecDeque<(([u8; 20], u64), [u64; 4])>) -> BTreeMap<([u8; 20], u64), [u64; 4]> {
    v.into_iter().collect()
}

#[derive(Clone)]
pub struct W(Option<u32>, [u64; 7]);
#[derive(Clone, Copy)]
pub enum E3 { A, B, C }
#[inline(never)]
pub fn up2(v: VecDeque<(u32, E3)>) -> BTreeMap<u32, E3> { v.into_iter().collect() }
#[inline(never)]
pub fn up3(v: VecDeque<(u64, W)>) -> BTreeMap<u64, W> { v.into_iter().collect() }
#[inline(never)]
pub fn up4(v: VecDeque<(std::num::NonZeroI32, [u64; 2])>) -> BTreeMap<std::num::NonZeroI32, [u64; 2]> { v.into_iter().collect() }
#[inline(never)]
pub fn up5(v: VecDeque<(std::num::NonZeroI32, u64)>) -> BTreeMap<std::num::NonZeroI32, u64> { v.into_iter().collect() }
#[derive(Clone)]
pub struct SS17(pub String, pub String, pub [u64; 17]);
#[derive(Clone)]
pub struct SS16(pub String, pub String, pub [u64; 16]);
#[derive(Clone)]
pub struct SSOV2(pub String, pub String, pub Option<String>, pub Vec<String>, pub [u64; 2]);
#[inline(never)]
pub fn up_ipp(v: VecDeque<((std::net::IpAddr, u16), u64)>) -> BTreeMap<(std::net::IpAddr, u16), u64> { v.into_iter().collect() }
