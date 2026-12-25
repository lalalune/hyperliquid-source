//! MIT. Static type and ownership model for the two #115 side iterators.
//! Derived from RE-010-i3919-exchange-side-clone/probe/exch/src/lib.rs (MIT).
//! Word and byte-array types specify layout only.
extern crate base;
use std::mem::ManuallyDrop;
type Addr = [u8; 20];
#[repr(C)]
struct RowSet(Vec<[u64; 4]>, u64, Addr);
#[repr(C)]
struct Layer(Option<(u64, Addr)>, Option<RowSet>, u64, u64, u64, u64, u64);
#[repr(C)]
struct Outer(Vec<[u64; 4]>, u64, Addr);
impl Clone for Outer {
    #[inline(always)]
    fn clone(&self) -> Self {
        let rows = &self.0;
        Self(copy_rows(rows), self.1, self.2)
    }
}
#[repr(C)]
pub struct Side<K> {
    info: K,
    first: u64,
    second: u64,
    a: u64,
    b: u64,
    nested: ManuallyDrop<Option<Layer>>,
    outer: ManuallyDrop<Option<Outer>>,
    count: u64,
    addr: Addr,
    tag: Option<[u8; 16]>,
}
type Spot = Side<Option<[u64; 2]>>;
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum Kind {
    A,
    B,
}
type Perp = Side<(Kind, u64)>;
const _: () = assert!(size_of::<Spot>() == 296 && size_of::<Perp>() == 288);
impl<K: Clone> Clone for Side<K> {
    #[inline(always)]
    fn clone(&self) -> Self {
        let info = self.info.clone();
        let tag = self.tag.clone();
        let count = self.count;
        let first = self.first;
        let second = self.second;
        let outer = (*self.outer).clone();
        let nested = (*self.nested).clone();
        Self {
            info,
            tag,
            count,
            first,
            second,
            outer: ManuallyDrop::new(outer),
            nested: ManuallyDrop::new(nested),
            a: self.a,
            b: self.b,
            addr: self.addr,
        }
    }
}
/// # Safety
/// The cursor must point to a valid element, disjoint from the cursor itself,
/// with room to advance to at most one past the allocation.
#[unsafe(no_mangle)]
pub unsafe fn spot(it: &mut *const Spot) -> Spot {
    let p = *it;
    unsafe {
        *it = p.add(1);
        (*p).clone()
    }
}
/// # Safety
/// The cursor must point to a valid element, disjoint from the cursor itself,
/// with room to advance to at most one past the allocation.
#[unsafe(no_mangle)]
pub unsafe fn perp(it: &mut *const Perp) -> Perp {
    let p = *it;
    unsafe {
        *it = p.add(1);
        (*p).clone()
    }
}

impl Clone for RowSet {
    #[inline(always)]
    fn clone(&self) -> Self {
        let addr = self.2;
        let rows = &self.0;
        Self(copy_rows(rows), self.1, addr)
    }
}

impl<K> Drop for Side<K> {
    #[inline(always)]
    // The two fully initialized options have one owner and no panicking
    // destructors. ManuallyDrop keeps declaration order independent of drop order.
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.outer);
            ManuallyDrop::drop(&mut self.nested)
        }
    }
}
impl Clone for Layer {
    #[inline(always)]
    fn clone(&self) -> Self {
        let h = self.0.clone();
        let x = self.2;
        let y = self.3;
        let rows = self.1.clone();
        Self(h, rows, x, y, self.4, self.5, self.6)
    }
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Spot, nested) == 56 && offset_of!(Perp, nested) == 48);
    assert!(offset_of!(Spot, outer) == 192 && offset_of!(Perp, outer) == 184);
    assert!(offset_of!(Layer, 1) == 40 && size_of::<Layer>() == 136);
    assert!(offset_of!(Spot, tag) == 276 && offset_of!(Perp, tag) == 268);
};
#[inline(always)]
fn copy_rows(src: &Vec<[u64; 4]>) -> Vec<[u64; 4]> {
    let n = src.as_slice().len();
    let mut dst = Vec::with_capacity(n);
    // SAFETY: n live Copy rows, a disjoint allocation for at least n rows,
    // and the length published only after the copy.
    unsafe {
        if n != 0 {
            std::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr(), n);
        }
        dst.set_len(n);
    }
    dst
}
