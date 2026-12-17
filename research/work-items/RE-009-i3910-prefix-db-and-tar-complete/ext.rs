#![forbid(unsafe_code)]

use std::fmt;
use std::hint::black_box;
use std::mem::ManuallyDrop;
use std::panic::Location;

pub struct ErrVtable {
    pub drop_fn: fn(&mut ErrObj),
    pub fmt_fn: fn(&ErrObj, &mut fmt::Formatter<'_>) -> fmt::Result,
}

pub struct ErrObj {
    pub vtable: &'static ErrVtable,
}

pub struct AnyhowErr(ManuallyDrop<Box<ErrObj>>);

impl Drop for AnyhowErr {
    #[inline]
    fn drop(&mut self) {
        let obj: &mut ErrObj = &mut *self.0;
        (obj.vtable.drop_fn)(obj);
    }
}

impl fmt::Debug for AnyhowErr {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (self.0.vtable.fmt_fn)(&self.0, f)
    }
}

pub type AnyhowResult<T> = Result<T, AnyhowErr>;

#[inline(never)]
#[track_caller]
pub fn fu_touch(path: &str) -> AnyhowResult<()> {
    if black_box(false) {
        panic!("touch");
    }
    black_box((path, Location::caller()));
    Ok(())
}

// RocksDB C FFI WriteBatch surface: `extern "C"` ABI is nounwind in Rust 1.95.
#[inline(never)]
pub extern "C" fn wb_create() -> usize {
    black_box(1)
}

#[inline(never)]
pub extern "C" fn wb_delete(wb: usize, ptr: *const u8, len: usize) {
    black_box((wb, ptr, len));
}

#[inline(never)]
pub extern "C" fn wb_count(wb: usize) -> i32 {
    black_box(wb);
    black_box(0)
}

#[inline(never)]
pub extern "C" fn wb_destroy(wb: usize) {
    black_box(wb);
}
