//! Independent layout and call probes. No database or runtime linkage.
#![deny(unsafe_op_in_unsafe_fn)]
use std::{collections::BTreeMap, ffi::CString, fmt::Debug, hint::black_box, path::PathBuf, sync::Arc};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Debug)]
pub struct Error {
    pub message: String,
}

// Only the C declaration enters this experiment. No executable is linked.
type Column = *mut std::ffi::c_void;
extern "C" {
    fn rocksdb_column_family_handle_destroy(handle: Column);
}

pub struct Handle(Column);
impl Drop for Handle {
    fn drop(&mut self) {
        // A live handle has one owning wrapper, consumed by Drop.
        unsafe { rocksdb_column_family_handle_destroy(self.0) }
    }
}

#[inline(never)]
unsafe fn convert(map: BTreeMap<String, Column>) -> BTreeMap<String, Handle> {
    map.into_iter().map(|(name, id)| (name, Handle(id))).collect()
}

#[derive(Clone)]
pub struct Keep {
    pub env: Option<Arc<u64>>,
    pub cache: Option<Arc<usize>>,
    pub block: Option<Option<Arc<usize>>>,
}

pub struct Options {
    pub id: usize,
    pub keep: Keep,
}

pub struct Descriptor {
    pub name: String,
    pub options: Options,
}

#[inline(never)]
pub fn names(input: &[Descriptor]) -> Vec<CString> {
    input.iter().map(|entry| CString::new(entry.name.as_bytes()).unwrap()).collect()
}

#[inline(never)]
pub fn guards(main: &Options, input: &[Descriptor]) -> Vec<Keep> {
    std::iter::once(main.keep.clone()).chain(input.iter().map(|x| x.options.keep.clone())).collect()
}

#[inline(never)]
pub fn encode(n: u64) -> Vec<u8> {
    rmp_serde::to_vec(&n).unwrap()
}

#[inline(never)]
pub fn skip(bytes: &[u8]) -> bool {
    rmp_serde::from_slice::<serde::de::IgnoredAny>(bytes).is_ok()
}

#[inline(never)]
pub fn reserve(v: &mut Vec<u8>, extra: usize) {
    v.reserve(extra)
}

#[inline(never)]
fn sort_key(v: &mut [(String, u64)]) {
    v.sort_by(|x,y| x.0.cmp(&y.0));
}

#[inline(never)]
fn sort_ordinary(v: &mut [(String, u64)]) {
    v.sort();
}

#[inline(never)]
fn sort_handle(v: &mut [(String, Handle)]) {
    v.sort_by(|x,y| x.0.cmp(&y.0));
}

#[inline(never)]
fn sort_handle2(v: &mut Vec<(String, Handle)>) {
    v.sort_by_key(|x| x.0.len());
}

#[inline(never)]
fn clear(map: &mut BTreeMap<String, Handle>) {
    map.clear();
}

#[inline(never)]
fn get_cell(cell: &std::sync::OnceLock<Arc<Vec<u8>>>) -> &Arc<Vec<u8>> {
    cell.get_or_init(|| Arc::new(Vec::new()))
}

#[cfg(properties)]
mod properties;
#[cfg(guards)]
#[allow(dead_code)]
mod guards;
fn main() {
    #[cfg(guards)]
    guards::retain();
    #[cfg(properties)]
    properties::retain();
    black_box(sort_key as *const ());
    black_box(sort_ordinary as *const ());
    black_box(sort_handle as *const ());
    black_box(sort_handle2 as *const ());
    black_box(clear as *const ());
    black_box(get_cell as *const ());
    black_box(<Vec<String> as Debug>::fmt as *const ());
    black_box(<Vec<(String, u64)> as Debug>::fmt as *const ());
    black_box(<Error as Debug>::fmt as *const ());
    black_box(<Vec<PathBuf> as Debug>::fmt as *const ());
    black_box(base64::encode::<&[u8]> as *const ());
    black_box(convert as *const ());
    black_box(names as *const ());
    black_box(guards as *const ());
    black_box(encode as *const ());
    black_box(skip as *const ());
    black_box(reserve as *const ());
    black_box(std::ptr::drop_in_place::<BTreeMap<String, Handle>> as *const ());
    assert_eq!(size_of::<Keep>(), 32);
    assert_eq!(size_of::<Descriptor>(), 64);
}
