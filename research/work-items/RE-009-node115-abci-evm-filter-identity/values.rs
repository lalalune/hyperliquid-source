#![forbid(unsafe_code)]
//! Monomorphizations reached from the other #115 ABCI diagnostic call sites.
use std::fmt;

#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
use limited_display::LimitedDisplay;

struct Quoted<T>(T);
impl<T: fmt::Debug> fmt::Display for Quoted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

#[derive(Debug)]
#[allow(dead_code)]
struct Duration(f64);

fn render(
    out: &mut dyn fmt::Write,
    text: &str,
    message: String,
    value: &u64,
    list: &Vec<u64>,
    duration: &Duration,
) -> fmt::Result {
    write!(
        out,
        "{} {} {} {} {}",
        LimitedDisplay(Quoted(&text)),
        message,
        LimitedDisplay(Quoted(value)),
        LimitedDisplay(Quoted(list)),
        LimitedDisplay(Quoted(duration))
    )
}

fn main() {
    std::hint::black_box(
        render as fn(&mut dyn fmt::Write, &str, String, &u64, &Vec<u64>, &Duration) -> fmt::Result,
    );
}
