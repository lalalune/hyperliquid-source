//! Retain the poll monomorphizations as independently inspectable functions.
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

#[inline(never)]
pub fn drive<F: Future>(future: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
    future.poll(cx)
}
