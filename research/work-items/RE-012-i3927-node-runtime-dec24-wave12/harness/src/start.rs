//! A route whose handler owns two captures.
use crate::routing::{post, Handler, MethodRouter};
use std::hint::black_box;
use std::sync::Arc;
#[derive(Clone)]
pub struct Context {
    a: Arc<u64>,
    b: Arc<u32>,
    c: Arc<u8>,
    d: u64,
}
#[derive(Clone)]
struct Run {
    node: Arc<u16>,
    context: Context,
}
impl Handler<()> for Run {
    fn run(&self, _: &()) -> u64 {
        black_box(self);
        1
    }
}
#[inline(never)]
pub fn route(node: Arc<u16>, context: Context) -> MethodRouter<()> {
    post(Run { node, context })
}
