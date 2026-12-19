use std::hint::black_box;
pub struct D(pub u64);
impl Drop for D { #[inline(never)] fn drop(&mut self) { if black_box(self.0) == 7 { panic!("d") } } }
#[repr(C)]
pub struct S376 { pub d: D, pub v: Vec<String>, pub s: String, pub b: Option<Box<[u8]>>, pub e: D, pub a: [u64; 37] }
#[repr(C)]
pub struct S296 { pub d: D, pub v: Vec<String>, pub s: String, pub b: Option<Box<[u8]>>, pub e: D, pub a: [u64; 27] }
#[inline(never)] pub fn up376(v: &mut Vec<S376>, x: S376) { v.push(x) }
#[inline(never)] pub fn up296(v: &mut Vec<S296>, x: S296) { v.push(x) }
