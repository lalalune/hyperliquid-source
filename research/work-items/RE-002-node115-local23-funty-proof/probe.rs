use bitvec::{order::{Lsb0, Msb0}, slice::{BitSlice, BitSliceIndex}};
use funty::Integral;

#[no_mangle]
pub fn read(bits: &BitSlice<usize, Lsb0>, n: usize) -> bool {
    *n.index(bits)
}

#[no_mangle]
pub fn mutable(bits: &mut BitSlice<usize, Lsb0>, n: usize) -> bool {
    *n.index_mut(bits)
}

#[no_mangle]
pub fn narrow(bits: &BitSlice<u32, Lsb0>, n: usize) -> bool {
    *n.index(bits)
}

#[no_mangle]
pub fn reversed(bits: &BitSlice<usize, Msb0>, n: usize) -> bool {
    *n.index(bits)
}

#[no_mangle]
pub fn selector(word: usize, bit: u8) -> bool {
    word & (<usize as Integral>::ONE << (bit & 63)) != <usize as Integral>::ZERO
}

#[no_mangle]
pub fn wide(bits: &BitSlice<u64, Lsb0>, n: usize) -> bool {
    *n.index(bits)
}
