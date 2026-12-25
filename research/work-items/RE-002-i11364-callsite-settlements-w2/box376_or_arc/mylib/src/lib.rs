#![forbid(unsafe_code)]
use std::any::Any;
use std::hint::black_box;
use std::sync::Arc;

pub struct ArcPayloadC(pub [u64; 6]);

/// 352-byte payload whose compiler-generated drop_in_place<Inner352> may unwind
/// (contains Box<dyn Any>) and retains local/dso_local linkage inside mylib,
/// producing a 5-byte direct call while Arc<ArcPayloadC>::drop_slow stays
/// external (6-byte GOT tail jump) and is inferred nounwind in the same CGU.
pub struct Inner352 {
    pub a: Box<dyn Any>,
    pub b: Box<dyn Any>,
    pub c: Box<dyn Any>,
    pub d: Box<dyn Any>,
    pub pad: [u64; 36],
}

pub struct Big376 {
    pub v: Vec<[u64; 4]>,
    pub inner: Inner352,
}

pub enum Box376OrArc {
    Boxed([u64; 4], Box<Big376>),
    Shared([u64; 4], Arc<ArcPayloadC>),
}

#[inline(never)]
pub fn keep_box376_or_arc(x: Box376OrArc) -> Box<dyn Any> {
    Box::new(x)
}

#[inline(never)]
pub fn touch_arc(x: Arc<ArcPayloadC>) {
    black_box(x);
}

#[inline(never)]
pub fn touch_inner352(x: Inner352) {
    black_box(x);
}
