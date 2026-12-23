#![forbid(unsafe_code)]
use smallvec::SmallVec;

pub fn push59(v: &mut SmallVec<[char; 59]>, x: char) {
    v.push(x)
}
pub fn push17(v: &mut SmallVec<[char; 17]>, x: char) {
    v.push(x)
}
pub fn push253(v: &mut SmallVec<[char; 253]>, x: char) {
    v.push(x)
}
pub fn grow59(v: &mut SmallVec<[char; 59]>, n: usize) -> Result<(), smallvec::CollectionAllocErr> {
    v.try_grow(n)
}
pub fn grow17(v: &mut SmallVec<[char; 17]>, n: usize) -> Result<(), smallvec::CollectionAllocErr> {
    v.try_grow(n)
}
pub fn grow253(
    v: &mut SmallVec<[char; 253]>,
    n: usize,
) -> Result<(), smallvec::CollectionAllocErr> {
    v.try_grow(n)
}
