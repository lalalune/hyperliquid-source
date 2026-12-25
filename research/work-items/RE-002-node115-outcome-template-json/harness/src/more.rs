//! Optional further records of the same crate (build device).
use super::{records::L1Map, sides::*, templates::*, Pretty};
use serde::Serialize;
use std::hint::black_box;
#[inline(never)]
fn w<T: Serialize>(n: usize) {
    let p = black_box(n as *const T);
    let mut v = Vec::new();
    // SAFETY: never run.
    let _ = black_box(unsafe { &*p }.serialize(&mut Pretty::with_formatter(&mut v, serde_json::ser::PrettyFormatter::new())).is_ok());
}
#[derive(Serialize)] pub struct B1 { a: SideMap<UnvalidatedString>, b: UnvalidatedString, c: Vec<String> }
#[derive(Serialize)] pub enum B6 { C { a: String }, D { b: u64 }, E(String), F(SideMap<String>) }
pub fn all(n: usize) {
    #[cfg(b1)] w::<B1>(n);
    #[cfg(b6)] w::<B6>(n);
    black_box(n);
}
