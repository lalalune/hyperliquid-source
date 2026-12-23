use reader::ReaderError;
use std::fmt::{Display, Formatter, Result};
#[no_mangle]
pub fn forward(error: &&ReaderError, sink: &mut Formatter<'_>) -> Result {
    Display::fmt(*error, sink)
}
