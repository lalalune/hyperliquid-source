#[path = "../../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;
use std::fmt::{Arguments, Display, Formatter, Result};

#[unsafe(no_mangle)]
#[inline(never)]
pub fn display_copy(value: &LimitedDisplay<Arguments<'_>>, f: &mut Formatter<'_>) -> Result {
    value.fmt(f)
}

fn main() {
    std::hint::black_box(
        display_copy as fn(&LimitedDisplay<Arguments<'_>>, &mut Formatter<'_>) -> Result,
    );
}
