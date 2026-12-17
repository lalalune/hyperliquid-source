// MIT. Independent recovery of the history key fill loop and its length guard.
use std::collections::btree_set;
pub type Key = [u8; 20];
#[repr(C)]
pub struct Sink<'a> { pub length: &'a mut usize, pub filled: usize, pub base: *mut Key }
impl Drop for Sink<'_> {
    fn drop(&mut self) { *self.length = self.filled; }
}
#[inline(never)]
fn next_key<'a>(iter: &mut btree_set::Iter<'a,Key>) -> Option<&'a Key> {
    #[cfg(test)]
    FAIL_AFTER.with(|n| if let Some(left)=n.get() {
        if left==0 { panic!("injected iterator unwind"); }
        n.set(Some(left-1));
    });
    iter.next()
}
/// # Safety
/// base must have room for filled plus every remaining key, with exclusive writes.
/// All pointer arithmetic must remain within that live allocation. The output
/// must not overlap iterator keys or the length word; filled must not overflow.
#[inline(never)]
pub unsafe fn fill_keys(iter: &btree_set::Iter<'_,Key>, sink: Sink<'_>) {
    let mut iter = iter.clone();
    let mut sink = std::mem::ManuallyDrop::new(sink);
    let filled = sink.filled;
    let base = sink.base;
    let mut sink = Sink { length: &mut *sink.length, filled, base };
    let mut out = sink.base.add(sink.filled);
    while let Some(key) = next_key(&mut iter) {
        std::ptr::copy_nonoverlapping(key, out, 1);
        sink.filled += 1;
        out = out.add(1);
    }
}

#[cfg(test)]
thread_local! { static FAIL_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) }; }
#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, panic::{catch_unwind, AssertUnwindSafe}};
    fn key(i: usize) -> Key {
        let mut k=[0u8;20];
        k[..8].copy_from_slice(&(i as u64).to_be_bytes());
        for j in 8..20 { k[j]=(i.wrapping_mul(j+17).wrapping_add(j*31)) as u8; }
        k
    }
    #[test]
    fn full_keys_prefix_and_iterator_copy() {
        for n in [0,1,2,10,11,12,20,21,22,64,65,128,256,1024] {
            let set:BTreeSet<_>=(0..n).rev().map(key).collect();
            for skip in [0,n/2,n] {
                let mut iter=set.iter();
                for _ in 0..skip { iter.next(); }
                let expected:Vec<_>=iter.clone().copied().collect();
                for prefix in [0,1,7] {
                    let mut storage=vec![[0xa5;20];prefix+expected.len()+1];
                    let mut len=usize::MAX;
                    unsafe { fill_keys(&iter,Sink{length:&mut len,filled:prefix,base:storage.as_mut_ptr()}); }
                    assert_eq!(len,prefix+expected.len());
                    assert_eq!(&storage[..prefix],vec![[0xa5;20];prefix]);
                    assert_eq!(&storage[prefix..len],expected);
                    assert_eq!(storage[len],[0xa5;20]);
                    assert_eq!(iter.clone().copied().collect::<Vec<_>>(),expected);
                }
            }
        }
    }
    #[test]
    fn every_byte_lane_and_unsigned_values() {
        for lane in 0..20 {
            let set:BTreeSet<_>=[0,1,127,128,255].into_iter().map(|v| { let mut k=[0;20]; k[lane]=v; k }).collect();
            let mut out=vec![[0xcc;20];set.len()];let mut len=0;
            unsafe { fill_keys(&set.iter(),Sink{length:&mut len,filled:0,base:out.as_mut_ptr()}); }
            let mut expected:Vec<_>=[0,1,127,128,255].into_iter().map(|v| {let mut k=[0;20];k[lane]=v;k}).collect();
            expected.sort();
            assert_eq!(out,expected);assert_eq!(len,5);
        }
    }
    #[test]
    fn unwind_commits_only_completed_copies() {
        let set:BTreeSet<_>=(0..22).map(key).collect();
        for completed in 0..=22 {
            let mut out=vec![[0x91;20];26];let mut len=usize::MAX;
            FAIL_AFTER.with(|n|n.set(Some(completed)));
            let result=catch_unwind(AssertUnwindSafe(||unsafe {
                fill_keys(&set.iter(),Sink{length:&mut len,filled:3,base:out.as_mut_ptr()});
            }));
            FAIL_AFTER.with(|n|n.set(None));
            assert!(result.is_err());assert_eq!(len,3+completed);
            assert_eq!(&out[3..len],&(0..completed).map(key).collect::<Vec<_>>());
            assert!(out[..3].iter().chain(out[len..].iter()).all(|k| *k==[0x91;20]));
        }
    }
}
