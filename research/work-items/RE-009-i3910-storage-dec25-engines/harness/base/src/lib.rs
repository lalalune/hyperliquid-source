//! Boundaries of the construction of the two engines of a node. Layouts only; no body here is the node's. MIT.
use std::{hint::black_box, mem::ManuallyDrop};

pub mod engine;
pub mod liner;
pub mod lock;
pub mod state;

unsafe extern "Rust" {
    /// Opaque work that may unwind. Defined by the binary.
    fn opaque(p: *const u8);
}
#[inline(always)]
pub fn work<T>(p: &T) {
    unsafe { opaque((p as *const T).cast()) }
}
/// A value of any type, for stand-ins.
#[inline(always)]
pub fn some<T>() -> T {
    black_box(None).unwrap()
}
/// Takes a value without using its drop code, which then belongs to the crate that needs it.
#[inline(always)]
pub fn take<T, R>(mut value: T) -> R {
    black_box(&mut value);
    let value = ManuallyDrop::new(value);
    work(&value);
    some()
}

/// Part of a value with drop code of its own.
pub struct Owned([u64; 1]);
impl Drop for Owned {
    #[inline(never)]
    fn drop(&mut self) {
        work(self)
    }
}
/// Many parts, so that the drop code of a value that holds them is large. One type per use keeps the drop codes apart.
macro_rules! parts { ($($name:ident)*) => { $(
    pub struct $name { a: Owned, b: Owned, c: Owned, d: Owned, e: Owned, f: Owned, g: Owned, h: Owned, i: Owned, j: Owned, k: Owned,
        l: Owned, m: Owned, n: Owned, o: Owned, p: Owned, q: Owned, r: Owned, s: Owned, t: Owned, u: Owned, v: Owned, w: Owned, x: Owned }
)* } }
parts!(P1 P2 P3 P5 P6 P7);
pub const PART: usize = 24;
