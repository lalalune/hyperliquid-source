#![no_std]
#[allow(dead_code)]
#[path = "../../../../src/node115-slice20-equal/sentinel_pair.rs"]
mod model;
use model::Range;

#[unsafe(no_mangle)]
pub fn single(a: Range<'_>, b: Range<'_>) -> bool {
    model::single(a, b)
}

#[unsafe(no_mangle)]
pub fn tag84(a: &(Range<'_>, [u64; 2]), b: &(Range<'_>, [u64; 2])) -> bool {
    model::tag84(a, b)
}
