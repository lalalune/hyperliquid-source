//! Single-method trait-object vtables whose header (drop, size, align) node 115 shares.
//! Each type has no drop glue; its size and alignment equal those of the node vtable it is
//! compared with. Real types where the slot label names them (bool, &str, &T); layout
//! stand-ins otherwise (the method identity rests on the registered slot window).
use core::fmt;
use serde_core::de::Expected;
use std::hint::black_box;

pub struct Local;
impl fmt::Debug for Local {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Local")
    }
}

pub struct L24(pub [u64; 3]);
pub struct L32(pub [u64; 4]);
pub struct L56(pub [u64; 7]);
pub struct L64(pub [u64; 8]);
impl fmt::Debug for L24 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_tuple("L24").field(&self.0[0]).finish()
    }
}
impl fmt::Debug for L32 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_tuple("L32").field(&self.0[0]).finish()
    }
}
impl fmt::Debug for L56 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_tuple("L56").field(&self.0[0]).finish()
    }
}
impl fmt::Debug for L64 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_tuple("L64").field(&self.0[0]).finish()
    }
}

/// serde_yaml 0.9.34 `ExpectedSeq(usize)`: `sequence of {} elements`.
pub struct ExpectedSeq(pub usize);
impl Expected for ExpectedSeq {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "sequence of {} elements", self.0)
    }
}

/// A zero-sized visitor whose expecting text is built with format arguments.
pub struct Zst;
impl Expected for Zst {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}<suffix>", black_box("u64"))
    }
}

#[inline(never)]
pub fn debug_objects() -> [&'static dyn fmt::Debug; 8] {
    static LOCAL: Local = Local;
    static REF: &Local = &LOCAL;
    static B: bool = true;
    static S: &str = "s";
    static A: L24 = L24([0; 3]);
    static C: L32 = L32([0; 4]);
    static D: L56 = L56([0; 7]);
    static E: L64 = L64([0; 8]);
    [&REF, &B, &S, &A, &C, &D, &E, &LOCAL]
}

#[inline(never)]
pub fn expected_objects() -> [&'static dyn Expected; 3] {
    static SEQ: ExpectedSeq = ExpectedSeq(2);
    static TEXT: &str = "a string";
    [&SEQ, &Zst, &TEXT]
}

fn main() {
    for o in black_box(debug_objects()) {
        println!("{:?}", o);
    }
    for o in black_box(expected_objects()) {
        println!("{}", o);
    }
}
