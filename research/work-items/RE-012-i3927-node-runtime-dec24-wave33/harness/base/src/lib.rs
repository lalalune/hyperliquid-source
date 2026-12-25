//! Types whose drop code is made in another crate, so that the matched function reaches it through the GOT.
use std::{hint::black_box, sync::Arc};

pub struct L0(Vec<String>);
pub struct L1(String, u64);
pub struct L2(Vec<String>, u64, String);
pub fn arcs(k: Arc<L0>, l: Arc<L1>, m: Arc<L2>) {
    black_box((&k, &l, &m));
}
/// A name with drop code of its own.
pub struct LockName(pub String);
impl Drop for LockName {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
        if black_box(3) == 1 {
            panic!();
        }
    }
}
