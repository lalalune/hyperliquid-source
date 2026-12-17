use bitvec::{domain::Domain, order::Lsb0, ptr::Const, slice::BitSlice};

#[no_mangle]
pub fn inspect_domain(bits: &BitSlice<usize, Lsb0>) -> Domain<'_, Const, usize, Lsb0> {
    bits.domain()
}

#[no_mangle]
pub fn inspect_bounds(bits: &mut BitSlice<usize, Lsb0>, index: usize) {
    bits.set(index, true);
}
