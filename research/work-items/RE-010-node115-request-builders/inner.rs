//! Callees outside this comparison. They only keep the call boundary.
use crate::types::*;
use std::hint::black_box as b;

unsafe extern "Rust" {
    pub fn resolve(registry: &Registry, index: usize, name: &String) -> Result<u64, Error>;
}
#[inline(never)]
pub fn parse(s: &mut State, texts: &Texts, extra: &mut Option<u64>) -> Result<Order, Error> {
    b((s, texts, extra));
    b(Err(Error::Last))
}
#[inline(never)]
pub fn submit(s: &mut State, u: &User, order: Order, number: Option<u64>) -> Check {
    b((s, u, &order, number));
    b(Ok(()))
}
#[inline(never)]
pub fn rename(s: &mut State, u: &User, v: Rename) -> Check {
    b((s, u, &v));
    b(Ok(()))
}
