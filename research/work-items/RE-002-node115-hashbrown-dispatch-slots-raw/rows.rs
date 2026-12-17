//! Compile-only dispatch tables for http-body and anyhow receivers.
#![forbid(unsafe_code)]
use bytes::Bytes;
use http_body::{Body, Empty, Full};
use std::{
    convert::Infallible,
    fmt::{Debug, Display},
    hint::black_box,
};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn retain<B: Body<Data = Bytes, Error = Infallible> + 'static>(body: B) {
    let mapped = body.map_err(|error| -> anyhow::Error { match error {} });
    let boxed: Box<dyn Body<Data = Bytes, Error = anyhow::Error>> = Box::new(mapped);
    black_box(boxed);
}

#[inline(never)]
fn project(display: anyhow::Error, debug: anyhow::Error) {
    let a: Box<dyn Display> = Box::new(display);
    let b: Box<dyn Debug> = Box::new(debug);
    black_box((a, b));
}

fn main() {
    black_box(retain::<String> as *const ());
    black_box(retain::<Empty<Bytes>> as *const ());
    black_box(retain::<Full<Bytes>> as *const ());
    black_box(project as *const ());
}
