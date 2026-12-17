use outcome::{outcome, Outcome};
use std::fmt::{Formatter, Result};

#[no_mangle]
pub fn dispatch(x: &&Outcome, f: &mut Formatter) -> Result {
    outcome(x, f)
}
