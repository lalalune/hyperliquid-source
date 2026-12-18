// MIT. Context type of the methods, in its own crate as in the node (Arc drop_slow is called through the GOT).
use std::sync::Arc;
pub struct Ctx {
    pub v: Vec<u64>,
    pub w: Arc<Vec<u8>>,
    pub d: Box<dyn std::any::Any + Send + Sync>,
}
/// A second and a third context. Their Arc drop code is the same, as for the two node contexts
/// whose shims use GOT slots 0x64e6ea8 and 0x64e6eb0.
pub struct Ctx2(pub Box<dyn std::any::Any + Send + Sync>, pub Vec<u8>);
pub struct Ctx3(pub Box<dyn std::any::Any + Send + Sync>, pub Vec<u16>);
pub fn hold2(a: Arc<Ctx2>, b: Arc<Ctx3>) -> usize {
    let n = a.1.len() + b.1.len();
    drop(std::hint::black_box((a, b)));
    n
}
pub fn hold(c: Arc<Ctx>) -> usize {
    let n = c.v.len();
    drop(std::hint::black_box(c));
    n
}
