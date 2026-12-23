// SPDX-License-Identifier: MIT
use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
type Key = [u8; 20];
pub enum Names {
    Flat(VecDeque<(Key, Name)>),
    Tree(BTreeMap<Key, Name>),
}
enum Cursor<'a> {
    Flat(vec_deque::Iter<'a, (Key, Name)>),
    Tree(btree_map::Iter<'a, Key, Name>),
}
impl<'a> Iterator for Cursor<'a> {
    type Item = (&'a Key, &'a Name);

    #[inline(always)]
    fn next(&mut self) -> Option<(&'a Key, &'a Name)> {
        match self {
            Self::Flat(i) => i.next().map(|(k, v)| (k, v)),
            Self::Tree(i) => advance(i),
        }
    }
}
#[repr(C)]
pub struct State {
    prefix: [u64; 2033],
    names: Names,
}
unsafe extern "Rust" {
    fn external_erase(n: &mut Names, k: &Key) -> Old;
    fn external_upsert(n: &mut Names, k: Key, v: Name) -> Old;
}
#[unsafe(no_mangle)]
pub fn display(out: &mut u16, s: &mut State, k: Key, v: Name) -> *mut u16 {
    let code = if v.0.is_empty() {
        erase(&mut s.names, &k);
        0x1a2
    } else if v.0.len() > 20 {
        0xe2
    } else if v.0.len() < 3 {
        0xe3
    } else {
        'scan: {
            let it = match &s.names {
                Names::Flat(q) => Cursor::Flat(q.iter()),
                Names::Tree(t) => Cursor::Tree(t.iter()),
            };
            for (_, existing) in it {
                if existing.0.as_str() == v.0.as_str() {
                    break 'scan 0xe4;
                }
            }
            upsert(&mut s.names, k, v);
            0x1a2
        }
    };
    *out = code;
    out
}
#[inline(never)]
fn advance<'a>(i: &mut btree_map::Iter<'a, Key, Name>) -> Option<(&'a Key, &'a Name)> {
    i.next()
}
#[inline(never)]
fn erase(n: &mut Names, k: &Key) -> Old {
    unsafe { external_erase(n, k) }
}
#[inline(never)]
fn upsert(n: &mut Names, k: Key, v: Name) -> Old {
    unsafe { external_upsert(n, k, v) }
}
#[repr(transparent)]
pub struct Name(std::mem::ManuallyDrop<String>);
unsafe extern "C" {
    fn release(p: *mut u8, n: usize, z: usize);
}
impl Drop for Name {
    fn drop(&mut self) {
        if self.0.capacity() != 0 {
            unsafe { release(self.0.as_mut_ptr(), self.0.capacity(), 0) }
        }
    }
}
#[cfg(not(test))]
fn main() {}
#[repr(C)]
struct Old {
    cap: usize,
    ptr: std::mem::MaybeUninit<*mut u8>,
    len: std::mem::MaybeUninit<usize>,
}
// Helper contract: absent sentinel or a valid String capacity. Only a nonzero
// present capacity permits reading the pointer for release.
impl Drop for Old {
    fn drop(&mut self) {
        if self.cap == 1 << 63 {
            return;
        }
        unsafe {
            std::hint::assert_unchecked(self.cap <= isize::MAX as usize);
            if self.cap != 0 {
                release(self.ptr.assume_init(), self.cap, 0)
            }
        }
    }
}

#[cfg(test)]
mod tests;
