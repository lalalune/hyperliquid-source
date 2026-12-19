#![allow(dead_code)]
use http::header::HeaderValue;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use http::header::{Bucket as Entry, ExtraValue as Extra};
#[inline(never)]
fn copy_vec<T: Clone>(v: &Vec<T>) -> Vec<T> {
    v.clone()
}
#[inline(never)]
fn copy_slice<T: Clone>(v: &[T]) -> Vec<T> {
    v.to_vec()
}
fn main() {
    black_box(copy_vec::<Extra<HeaderValue>> as fn(_) -> _);
    black_box(copy_vec::<Entry<HeaderValue>> as fn(_) -> _);
    black_box(copy_slice::<Extra<HeaderValue>> as fn(_) -> _);
    black_box(copy_slice::<Entry<HeaderValue>> as fn(_) -> _);
}
