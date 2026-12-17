#![no_std]
#[path = "../../../../src/node115-slice20-equal/sentinel_pair.rs"]
mod model;
use model::Range;

#[unsafe(no_mangle)]
pub fn tag116(a: &[Range<'_>; 2], b: &[Range<'_>; 2]) -> bool {
    model::tag116(a, b)
}
