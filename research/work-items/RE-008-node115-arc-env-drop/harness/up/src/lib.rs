#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::sync::Arc;
pub struct P1 { pub v: Vec<u64>, pub s: String }
pub struct P2 { pub v: Vec<[u64; 3]> }
pub struct P3 { pub s: String, pub w: Vec<u8> }
pub fn r1(a: Arc<P1>) -> usize { let n = a.v.len(); drop(a); n }
pub fn r2(a: Arc<P2>) -> usize { let n = a.v.len(); drop(a); n }
pub fn r3(a: Arc<P3>) -> usize { let n = a.w.len(); drop(a); n }
