use crate::{filler, opaque, retry::sleep_retry, Error};
use std::{hint::black_box, panic::Location};

#[derive(Debug, Clone, Copy)]
pub struct ZipInnerArgs {
    pub silent: bool,
    pub remove_orig: bool,
}

/// Stand-in for 0x1505f90.
#[track_caller]
#[inline(never)]
fn zip_inner(src: &str, args: ZipInnerArgs) -> Result<String, Error> {
    unsafe { opaque(src.as_ptr()) };
    black_box(Location::caller());
    if black_box(args.remove_orig) {
        Err(anyhow::anyhow!("no"))
    } else {
        Ok(format!("{src}.lz4"))
    }
}

pub fn zip_with(src: &str, args: ZipInnerArgs) -> Result<String, Error> {
    sleep_retry(|| zip_inner(src, args), "zip_inner_retry", None)
        .map_err(|error| anyhow::anyhow!("zip_inner_retry {src}, {args:?}: {error}"))
}

pub fn zip(src: &str) -> Result<String, Error> {
    zip_with(src, ZipInnerArgs { silent: false, remove_orig: true })
}

/// Other callers keep the arguments variable.
#[inline(never)]
pub fn others(a: &str, args: ZipInnerArgs) -> bool {
    zip_with(a, args).is_ok() && zip_with("b", ZipInnerArgs { silent: true, remove_orig: args.silent }).is_ok()
}

filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
