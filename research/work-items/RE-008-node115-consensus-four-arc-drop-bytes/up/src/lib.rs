//! Upstream crate: owns the Arc payload types and gives each one an Arc::<T>::drop_slow user.
use std::sync::Arc;
pub struct A { pub v: Vec<u64>, pub pad: [u64; 100] }
pub struct B { pub v: Vec<u32>, pub pad: [u64; 100] }
pub struct C { pub s: String, pub t: String }
pub struct D { pub s: Vec<String>, pub pad: [u64; 20] }
pub fn ka(a: Arc<A>) -> usize { let n = a.v.len(); drop(a); n }
pub fn kb(a: Arc<B>) -> usize { let n = a.v.len(); drop(a); n }
pub fn kc(a: Arc<C>) -> usize { let n = a.s.len(); drop(a); n }
pub fn kd(a: Arc<D>) -> usize { let n = a.s.len(); drop(a); n }
