use order::{order, Order};
use std::fmt::{Formatter, Result};

#[no_mangle]
pub fn oref(x: &&Order, f: &mut Formatter) -> Result {
    order(x, f)
}
