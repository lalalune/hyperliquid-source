//! Compile-only LSDA witness. The two layouts come from the wave 6 and 7
//! probes. The finish functions model call boundaries that can unwind.
//! They make no claim about the contents or behavior of those callees.
#![allow(dead_code)]
use std::{any::Any, hint::black_box, sync::Arc};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct ArcPayloadC(pub Vec<u8>);
struct UnwindDrop352([u64; 44]);
struct Unw400([u64; 50]);
struct Elem432([u64; 54]);
#[inline(never)]
fn finish(x: &mut [u64; 44]) {
    if black_box(false) {
        panic!()
    }
    black_box(x);
}
#[inline(never)]
fn finish400(x: &mut [u64; 50]) {
    if black_box(false) {
        panic!()
    }
    black_box(x);
}
impl Drop for UnwindDrop352 {
    fn drop(&mut self) {
        finish(&mut self.0)
    }
}
impl Drop for Unw400 {
    fn drop(&mut self) {
        finish400(&mut self.0)
    }
}
// The private call models the out-of-line element cleanup. The Vec itself
// still frees its allocation on the success and exceptional paths.
struct Batch(Vec<Elem432>);
#[inline(never)]
fn finish_batch(v: &Vec<Elem432>) {
    if black_box(false) {
        panic!()
    }
    black_box(v);
}
impl Drop for Batch {
    fn drop(&mut self) {
        finish_batch(&self.0)
    }
}
struct Big376 {
    v: Vec<[u64; 4]>,
    inner: UnwindDrop352,
}
enum Box376OrArc {
    Boxed([u64; 4], Box<Big376>),
    Shared([u64; 4], Arc<ArcPayloadC>),
}
enum EnumBoxArcVec {
    Boxed(Box<Unw400>),
    Shared(Arc<ArcPayloadC>),
    VecArm(Batch),
    Unit,
}
pub fn keep_box376(v: Arc<ArcPayloadC>) -> Box<dyn Any> {
    Box::new(Box376OrArc::Shared([0; 4], v))
}
pub fn keep_enum(v: Arc<ArcPayloadC>) -> Box<dyn Any> {
    Box::new(EnumBoxArcVec::Shared(v))
}
pub fn keep_arc(v: Arc<ArcPayloadC>) {
    black_box(v);
}
// Negative control: the allocation stays the same size but the helper
// must now handle a potential panic when dropping the payload.
#[cfg(may_unwind)]
impl Drop for ArcPayloadC {
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
    }
}

// A further caller keeps the enum drop away from the end of the object's
// unwind records. The two builds use precisely the same roots.
#[cfg(list)]
pub fn keep_list(v: Arc<ArcPayloadC>) -> Box<dyn Any> {
    Box::new(vec![EnumBoxArcVec::Shared(v)])
}
