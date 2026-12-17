use futures_util::future::Ready;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

#[repr(u64)]
pub enum Value {
    A([u64; 19]),
    B,
    C,
    D,
}

#[no_mangle]
pub fn poll_ready(f: Pin<&mut Ready<Value>>, cx: &mut Context<'_>) -> Poll<Value> {
    f.poll(cx)
}

#[no_mangle]
pub fn poll_boxed(f: Pin<&mut Pin<Box<Ready<Value>>>>, cx: &mut Context<'_>) -> Poll<Value> {
    f.poll(cx)
}
