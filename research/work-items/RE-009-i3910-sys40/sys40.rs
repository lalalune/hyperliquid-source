// MIT. Compiler probes for the two layout-specific forms. No executable runs.
#![allow(dead_code)]
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::hint::black_box;
use std::ptr::drop_in_place;
use std::ffi::c_void;

#[global_allocator]
static ALLOCATOR: adapter::Jemalloc = adapter::Jemalloc;

unsafe extern "C" {
    fn rocksdb_column_family_handle_destroy(handle: *mut c_void);
}
struct Family(*mut c_void);
impl Drop for Family {
    fn drop(&mut self) {
        unsafe { rocksdb_column_family_handle_destroy(self.0) }
    }
}

#[derive(Debug)]
struct BookOrderKey(u64);
#[derive(Debug)]
struct PriorityRate(u32);
#[derive(Debug)]
struct LongOrderLabel(u64);

#[inline(never)]
fn consume(families: BTreeMap<String, Family>) {
    drop(families);
}
fn main() {
    black_box(<&BookOrderKey as Debug>::fmt as *const ());
    black_box(<&&BookOrderKey as Debug>::fmt as *const ());
    black_box(<&PriorityRate as Debug>::fmt as *const ());
    black_box(<&LongOrderLabel as Debug>::fmt as *const ());
    black_box(<&u64 as Debug>::fmt as *const ());
    black_box(<&u32 as Debug>::fmt as *const ());
    black_box(consume as *const ());
    black_box(drop_in_place::<BTreeMap<String, Family>> as *const ());
    black_box(drop_in_place::<BTreeMap<String, usize>> as *const ());
}
