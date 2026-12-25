//! Minimal probe for the README's Arc::new note: does rustc 1.95.0 write the result of an
//! out-of-line by-value builder call straight into the ArcInner temp? MIT; compiled, never run.
use std::collections::BTreeMap;
use std::sync::Arc;
pub struct Big { a: [u64; 266], m: BTreeMap<u64, u64> }
pub struct B { a: [u64; 115], m: BTreeMap<u64, u64> }
impl B {
    #[inline(never)]
    pub fn build(self) -> Big { unsafe { mk(self) } }
}
unsafe extern "Rust" { fn mk(b: B) -> Big; }
#[inline(never)]
#[no_mangle]
pub fn t1(b: B) -> Arc<Big> { Arc::new(b.build()) }
fn main() { std::hint::black_box(t1 as fn(B) -> Arc<Big>); }
