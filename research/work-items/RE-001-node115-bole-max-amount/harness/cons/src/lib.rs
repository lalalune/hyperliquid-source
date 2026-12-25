#![forbid(unsafe_code)]
//! Users of the shared functions. Build context only.
pub mod company;
use l1::bole::{health::*, reserve::*, user_state::*};
use l1::meta::Meta;
use std::hint::black_box as bb;

#[inline(never)] pub fn mx(b: &UserBole, t: u64, op: Op, l: Limits, m: &Meta, r: &Registry) { probe_max(b, t, op, l, m, r); }
#[inline(never)] pub fn mx_b(b: &UserBole, t: u64, op: Op, l: Limits, m: &Meta, r: &Registry) { probe_max_b(b, t, op, l, m, r); }
#[inline(never)] pub fn s0(b: &UserBole, r: &Registry, m: &Meta) { bb(summary(b, r, m, None).is_ok()); }

pub fn keep() { bb((mx as *const (), mx_b as *const (), s0 as *const ())); company::keep(); }
