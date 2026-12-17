#![no_std]
#[path = "../../../../src/node115-slice20-equal/optional_widths.rs"]
mod model;
use model::Field;

#[unsafe(no_mangle)]
pub fn tag46(a: &(Field<u32>, [u8; 20]), b: &(Field<u32>, [u8; 20])) -> bool {
    model::tag46(a, b)
}

#[unsafe(no_mangle)]
pub fn tag72(a: &(Field<u64>, &[u8]), b: &(Field<u64>, &[u8])) -> bool {
    model::tag72(a, b)
}
