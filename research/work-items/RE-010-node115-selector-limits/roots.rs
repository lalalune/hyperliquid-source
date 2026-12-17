//! Offline roots for the five bounded selector helpers.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../../src/action-dispatch/src/dispatch.rs"]
mod dispatch;
#[path = "../../../src/action-dispatch/src/limits.rs"]
mod limits;

use dispatch::{Modification, Rows};
use limits::*;
use std::{collections::BTreeSet, hint::black_box, slice::Iter};

#[repr(u16)]
pub enum Error<'a, T> {
    Other([u128; 6]),
    Length(&'a T) = LENGTH_ERROR,
    Last = 0x1a1,
}

impl<'a, T> From<TooLong<'a, T>> for Error<'a, T> {
    fn from(error: TooLong<'a, T>) -> Self {
        Self::Length(error.0)
    }
}

type Context = [u64; 16];
type Selection<'a, T> = Result<BTreeSet<(usize, usize)>, Error<'a, T>>;
const _: () = {
    assert!(size_of::<Modification>() == 80);
    assert!(size_of::<Cancel>() == 16);
    assert!(size_of::<CancelByCloid>() == 20);
    assert!(size_of::<Selection<'static, String>>() == 112);
};

// Three different iterator consumers. Their contents are outside the windows.
#[inline(never)]
fn collect_rows<'a, T>(args: (Iter<'a, T>, &Context)) -> Selection<'a, Rows<T>> {
    let _ = black_box((args, size_of::<T>()));
    black_box(Ok(Default::default()))
}

macro_rules! root {
    ($name:ident, $t:ty) => {
        pub fn $name<'a>(v: &'a Rows<$t>, context: &Context) -> Selection<'a, Rows<$t>> {
            select_batch(v, context, collect_rows)
        }
    };
}
root!(batch, Modification);
root!(cancel, Cancel);
root!(cloid, CancelByCloid);

#[inline(never)]
fn resolve_send<'a>(ctx: &Context, from: &str, to: &str, token: &str) -> Selection<'a, String> {
    black_box((ctx, from, to, token));
    black_box(Ok(Default::default()))
}

// The two distinct #115 FDEs call the same resolver with the same ABI.
pub fn transfer<'a>(v: &'a TransferFields, ctx: &Context) -> Selection<'a, String> {
    v.select(ctx, resolve_send)
}
