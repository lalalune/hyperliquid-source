#![forbid(unsafe_code)]
//! Live variant. The outer Debug implementation calls a separate f64 formatter.
use std::fmt;

#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;

struct Seconds<'a>(&'a f64);

impl fmt::Debug for Seconds<'_> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.0, f)
    }
}

#[derive(Debug)]
#[allow(dead_code)]
struct Duration<'a>(Seconds<'a>);

struct Field<'a>(&'a f64);

impl fmt::Display for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&Duration(Seconds(self.0)), f)
    }
}

fn render(out: &mut dyn fmt::Write, value: &f64) -> fmt::Result {
    write!(out, "{}", LimitedDisplay(Field(value)))
}

fn main() {
    // Expose both addresses. In the reduced probe LLVM otherwise specializes
    // the inner argument and removes a load from the borrowed-value adapter.
    std::hint::black_box(
        <Seconds<'static> as fmt::Debug>::fmt
            as fn(&Seconds<'static>, &mut fmt::Formatter) -> fmt::Result,
    );
    std::hint::black_box(
        <Field<'static> as fmt::Display>::fmt
            as fn(&Field<'static>, &mut fmt::Formatter) -> fmt::Result,
    );
    std::hint::black_box(render as fn(&mut dyn fmt::Write, &f64) -> fmt::Result);
}
