use crate::*;
#[repr(C)]
pub struct I { s: String, d: Dq<[u64; 2], [u64; 6]>, y: [u64; 4], e: Option<anyhow::Error> }
#[repr(C)]
pub struct Q { x: [u64; 3], i: I, z: [u64; 2], a: P1, z2: u64, b: Unw<193, 4> }
pins!(Q, Unw<193, 4>, BTreeMap<u64, [u64; 6]>);
