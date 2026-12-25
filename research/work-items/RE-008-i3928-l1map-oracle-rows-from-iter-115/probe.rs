//! Rebuild of the node #115 L1Map<Key, Value>::from_iter at 0x3bcb6c0 over the RE-007 oracle kind rows. All names are ours.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

fn flags(layout: Layout) -> i32 {
    let natural = layout.align() <= 16 && layout.align() <= layout.size();
    if natural { 0 } else { layout.align().trailing_zeros() as i32 }
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let f = flags(layout);
        if f == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(layout)) }
    }
}

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Address([u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Key32([u8; 32]);

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline(always)]
    fn from_sorted_vec(vec: Vec<(K, V)>) -> Self {
        if vec.len() > 64 {
            Self::Large(vec.into_iter().collect())
        } else {
            let mut d = VecDeque::from(vec);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted_vec(vec)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OracleKind {
    First,
    Second,
    Third,
}

const COUNT: usize = 3;

/// What strum's `EnumIter` derive generates. A macro gives every overflow
/// check one source location, as a derive does, so the panics are shared.
macro_rules! enum_iter {
    () => {
        pub struct OracleKindIter {
            idx: usize,
            back_idx: usize,
        }

        impl OracleKind {
            pub fn iter() -> OracleKindIter {
                OracleKindIter { idx: 0, back_idx: 0 }
            }
        }

        impl OracleKindIter {
            fn get(&self, idx: usize) -> Option<OracleKind> {
                match idx {
                    0 => Some(OracleKind::First),
                    1 => Some(OracleKind::Second),
                    2 => Some(OracleKind::Third),
                    _ => None,
                }
            }
        }

        impl Iterator for OracleKindIter {
            type Item = OracleKind;

            fn next(&mut self) -> Option<OracleKind> {
                self.nth(0)
            }

            fn size_hint(&self) -> (usize, Option<usize>) {
                let left = if self.idx + self.back_idx >= COUNT {
                    0
                } else {
                    COUNT - self.idx - self.back_idx
                };
                (left, Some(left))
            }

            fn nth(&mut self, n: usize) -> Option<OracleKind> {
                let idx = self.idx + n + 1;
                if idx + self.back_idx > COUNT {
                    self.idx = COUNT;
                    None
                } else {
                    self.idx = idx;
                    self.get(idx - 1)
                }
            }
        }
    };
}

enum_iter!();

/// 16 bytes. 0x3d9b0c0 compares the tag, then `id`, then `kind`.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    #[allow(dead_code)]
    Kind(OracleKind),
    Other { id: u64, kind: OracleKind },
}

/// 40 bytes, all unset here. The payload types are assumptions.
#[derive(Debug, Default, PartialEq)]
pub struct Value {
    pub a: Option<u64>,
    pub b: Option<u64>,
    pub c: Option<bool>,
    pub d: Option<bool>,
    pub e: Option<bool>,
}

/// One unset row per kind.
#[inline(never)]
pub fn rows(id: &u64) -> Vec<(Key, Value)> {
    let row = |kind| (Key::Other { id: *id, kind }, Value::default());
    OracleKind::iter().map(row).collect()
}


#[unsafe(no_mangle)]
pub fn trigger_oracle_rows(id: &u64) -> L1Map<Key, Value> {
    OracleKind::iter().map(|kind| (Key::Other { id: *id, kind }, Value::default())).collect()
}
