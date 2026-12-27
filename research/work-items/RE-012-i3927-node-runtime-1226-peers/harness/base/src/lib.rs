pub mod error;
pub mod sync;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address(pub [u8; 20]);

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Owned<K, V> {
    Small(std::collections::vec_deque::IntoIter<(K, V)>),
    Large(std::collections::btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for Owned<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(r) => r.next(),
            Self::Large(t) => t.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(r) => r.size_hint(),
            Self::Large(t) => t.size_hint(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = Owned<K, V>;
    fn into_iter(self) -> Owned<K, V> {
        match self {
            Self::Small(r) => Owned::Small(r.into_iter()),
            Self::Large(t) => Owned::Large(t.into_iter()),
        }
    }
}
impl<K: Ord + Copy, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Small(rows) => rows
                .binary_search_by(|(k, _)| (*k).cmp(&*key))
                .ok()
                .and_then(|idx| rows.get(idx).map(|(_, v)| v)),
            Self::Large(rows) => rows.get(key),
        }
    }
}

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}
pub struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        unsafe {
            if f == 0 {
                _rjem_malloc(layout.size())
            } else {
                _rjem_mallocx(layout.size(), f)
            }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

/// One-word error object with its drop behind the first word, like anyhow::Error.
pub struct Any(std::ptr::NonNull<unsafe fn(*mut u8)>);
impl Drop for Any {
    #[inline]
    fn drop(&mut self) {
        unsafe { (*self.0.as_ptr())(self.0.as_ptr() as *mut u8) }
    }
}

#[derive(Clone, Copy)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
unsafe extern "Rust" {
    fn recover_impl(sig: &Signature, hash: [u8; 32]) -> Result<Address, Any>;
    fn blake3_impl(bytes: &[u8]) -> [u8; 32];
}
impl Signature {
    #[inline(never)]
    pub fn recover(&self, hash: [u8; 32]) -> Result<Address, Any> {
        unsafe { recover_impl(self, hash) }
    }
}
pub trait Wire {
    fn write(&self, out: &mut Vec<u8>);
}
#[inline(never)]
pub fn rmp_blake3<T: Wire>(value: &T) -> [u8; 32] {
    let mut out = Vec::new();
    value.write(&mut out);
    unsafe { blake3_impl(&out) }
}
