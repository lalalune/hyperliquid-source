//! Registry lookup projection at the observed panic location.
use support::{Failure, House};

// Only the bounds check and the error drop survive in the caller.
// The returned house is unused. Keep the unwrap location pinned.
//
// Failure and Error model different copies of the error destructor.
#[inline]
pub fn get(houses: &[House], i: usize) -> &House {
    let v = houses.get(i);
    v.ok_or(Failure::NoDex).unwrap()
}
