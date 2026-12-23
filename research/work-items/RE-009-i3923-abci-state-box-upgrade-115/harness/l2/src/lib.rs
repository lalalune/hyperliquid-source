//! RE-009 #3923 (MIT). Layout stand-ins: only sizes, by-value passing and an unwinding drop of B matter.
pub struct A { pub v: [u64; 0x27a8 / 8] }
pub struct B { pub s: Vec<String>, pub d: Option<Box<dyn std::any::Any>>, pub r: [u64; (0x42c8 - 40) / 8] }
pub struct X { pub s: String, pub n: u64 }
pub struct Y { pub s: String, pub t: Vec<u64> }
#[inline(never)]
pub fn upgrade(a: &A, x: X, y: Y) -> B {
    let mut r = [0u64; (0x42c8 - 40) / 8];
    r[..0x27a8 / 8].copy_from_slice(&a.v);
    r[0] = x.n + x.s.len() as u64; r[1] = y.t.len() as u64 + y.s.len() as u64;
    B { s: vec![String::from("x")], d: None, r }
}
