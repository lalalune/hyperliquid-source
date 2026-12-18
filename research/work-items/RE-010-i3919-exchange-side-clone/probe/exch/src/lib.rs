//! MIT. Static type and ownership model for the two #115 side iterators.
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
        // SAFETY: Vec's live range cannot exceed its allocation, at most isize::MAX bytes.
        unsafe {
            std::hint::assert_unchecked(rows.len() <= isize::MAX as usize / size_of::<[u64; 4]>());
        }
        Self(rows.clone(), self.1, self.2)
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
        // SAFETY: Vec's live range cannot exceed its allocation, at most isize::MAX bytes.
        unsafe {
            std::hint::assert_unchecked(rows.len() <= isize::MAX as usize / size_of::<[u64; 4]>());
        }
        Self(rows.clone(), self.1, addr)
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
#[unsafe(no_mangle)]
pub fn pair_a() -> unsafe fn(*mut [Spot; 2]) {
    std::ptr::drop_in_place
}
#[unsafe(no_mangle)]
pub fn pair_b() -> unsafe fn(*mut [Perp; 2]) {
    std::ptr::drop_in_place
}
#[unsafe(no_mangle)]
pub fn slice_a() -> unsafe fn(*mut [Spot]) {
    std::ptr::drop_in_place
}
#[unsafe(no_mangle)]
pub fn slice_b() -> unsafe fn(*mut [Perp]) {
    std::ptr::drop_in_place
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

#[unsafe(no_mangle)]
pub fn absent_a() -> Option<[Spot; 2]> {
    None
}
#[unsafe(no_mangle)]
pub fn absent_b() -> Option<[Perp; 2]> {
    None
}

// An equally wide prefix without the two-state restriction.
type Plain = Side<(u64, u64)>;
#[unsafe(no_mangle)]
pub fn absent_plain() -> Option<[Plain; 2]> {
    None
}
/// # Safety
/// Same cursor validity requirements as perp.
#[unsafe(no_mangle)]
pub unsafe fn plain(it: &mut *const Plain) -> Plain {
    let p = *it;
    unsafe {
        *it = p.add(1);
        (*p).clone()
    }
}

// The final three bytes are padding. The first two words of the suffix
// change physical order between the source and the argument.
#[repr(C)]
pub struct Suffix {
    index: u64,
    price: u64,
    rest: [u64; 4],
    end: u32,
    flag: u8,
}
#[repr(C)]
pub struct Update<T> {
    pair: [T; 2],
    price: u64,
    index: u64,
    rest: [u64; 4],
    end: u32,
    flag: u8,
}
fn update<T>(pair: [T; 2], tail: &Suffix) -> Update<T> {
    Update {
        pair,
        price: tail.price,
        index: tail.index,
        rest: tail.rest,
        end: tail.end,
        flag: tail.flag,
    }
}
#[unsafe(no_mangle)]
pub fn change_a(pair: [Spot; 2], tail: &Suffix) -> Update<Spot> {
    update(pair, tail)
}
#[unsafe(no_mangle)]
pub fn change_b(pair: [Perp; 2], tail: &Suffix) -> Update<Perp> {
    update(pair, tail)
}
const _: () = {
    assert!(size_of::<Update<Spot>>() == 648);
    assert!(size_of::<Update<Perp>>() == 632);
};
