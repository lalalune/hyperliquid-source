//! Static Result cleanup models (MIT). None of the probe code runs.
use myinner::error::ActionError;
use std::hint::black_box;
use std::ptr::drop_in_place;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
// Opaque owning payloads. Only stride and whether element drop can unwind
// are inputs here. The boxed field does not identify a node vtable.
pub struct Row<const N: usize>([u64; N], Box<dyn Send>);
#[repr(C)]
pub struct Nested<const N: usize>([u64; N], String, Vec<String>, Box<dyn Send>);
fn retain<T>() {
    black_box(drop_in_place::<Result<T, ActionError>> as unsafe fn(*mut Result<T, ActionError>));
}
#[repr(C)]
pub struct Open(String, [u64; 8]);
#[repr(C)]
pub struct Position([u64; 4], String, [u64; 11]);
#[repr(C)]
// The tail forces an explicit result tag. Its actual size is unknown.
pub struct State(Vec<Position>, [u64; 14]);
fn main() {
    retain::<Vec<Open>>();
    retain::<State>();
    retain::<Vec<Nested<13>>>();
    retain::<Option<Vec<Nested<26>>>>();
    retain::<Option<Vec<Row<41>>>>();
}
