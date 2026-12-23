use primitive_types::{H160, U256};
use std::fmt::{self, Display, Formatter};

#[repr(transparent)]
pub struct Address(H160);

impl Display for Address {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

#[no_mangle]
pub fn borrowed(x: &&Address, f: &mut Formatter<'_>) -> fmt::Result {
    write!(f, "{}", **x)
}

#[no_mangle]
pub fn debug_address(x: &&Address, f: &mut Formatter<'_>) -> fmt::Result {
    write!(f, "{:?}", (*x).0)
}

#[no_mangle]
pub fn amount(x: &&U256, f: &mut Formatter<'_>) -> fmt::Result {
    Display::fmt(*x, f)
}
