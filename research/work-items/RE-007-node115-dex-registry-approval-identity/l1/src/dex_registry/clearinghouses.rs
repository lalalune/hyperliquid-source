//! Registry lookup projection at the observed panic location.
use crate::House;
use support::Failure;

// Only the bounds check and the error drop survive in the caller.
//
// Failure and Error model different copies of the error destructor.
#[inline]
pub fn get(houses: &[House], i: usize) -> &House {
    let v = houses.get(i);
    v.ok_or(Failure::NoDex).unwrap()
}
