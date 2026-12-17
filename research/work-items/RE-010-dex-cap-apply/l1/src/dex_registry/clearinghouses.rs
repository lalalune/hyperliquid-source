//! Projection of the mutable house lookup, #115 at 0x648b9a8.
//! The path, line and column are constraints on the comparison.
use super::House;
use support::L1Error;

// 0x156 is constructed even for a successful lookup.
// Both paths use the same error destructor, also in the vtable.
// This type supplies the layout and an out-of-line Drop only.
#[inline(always)]
pub fn lookup(
    houses: &mut [House],
    pdi: usize,
) -> &mut House {
    let candidate = houses.get_mut(pdi);
    // Keep the observed call site at line 17, column 33.
    use L1Error::UnknownPdi;
    candidate.ok_or(UnknownPdi).unwrap()
}
