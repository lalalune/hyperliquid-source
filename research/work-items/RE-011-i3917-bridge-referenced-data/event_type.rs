//! The `expecting` method that `#[derive(serde::Deserialize)]` writes for `enum EventType`.
//! It only passes the literal "enum EventType" to `Formatter::write_str`, which thin LTO inlines.
use std::fmt;
use std::hint::black_box;

struct EventTypeVisitor;

impl EventTypeVisitor {
    #[inline(never)]
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Formatter::write_str(f, "enum EventType")
    }
}

fn main() {
    black_box(EventTypeVisitor::expecting as fn(&EventTypeVisitor, &mut fmt::Formatter<'_>) -> fmt::Result);
    black_box(EventTypeVisitor);
}
