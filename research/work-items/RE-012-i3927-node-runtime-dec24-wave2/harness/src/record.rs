//! 0x2aa6250 (437 B): drop glue of a plain record: four hash tables, a String, an optional failure (text plus an
//! optional thin boxed error) and an optional value with its own glue.
use std::collections::HashMap;
use std::hint::black_box;
use crate::opaque::*;
/// Boxed error whose first word points to a table that starts with its drop function (as anyhow::Error).
pub struct ErrPtr(std::ptr::NonNull<&'static unsafe fn(std::ptr::NonNull<()>)>);
impl Drop for ErrPtr {
    fn drop(&mut self) { unsafe { (**self.0.as_ref())(self.0.cast()) } }
}
#[repr(C)]
pub struct Fail { text: String, k: [u64; 4], err: Option<ErrPtr> }
#[repr(C)]
pub struct Head { k: [u64; 5], name: String, fail: Option<Fail>, z: [u64; 2] }
pub struct Wide { m: HashMap<u64, [u64; 4]>, k: [u64; 3] }
pub struct S {
    a: Wide,
    b: HashMap<u64, [u64; 3]>,
    c: Head,
    d: HashMap<u8, [u8; 16]>,
    e: Option<Nq<90, 0x13>>,
    f: HashMap<u64, [u64; 3]>,
}
pub fn keep() -> usize { pin::<S>() }
