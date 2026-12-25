//! Stand-ins for the shared helpers: the float conversion, the overflow report and the bounded formatter.
use std::fmt::{self, Display, Formatter, Write};
use std::panic::Location;

/// Scaled float to integer: non-finite values become zero, others are limited to the range of `i64`.
pub fn finite_clamp(x: f64, low: f64, high: f64) -> f64 {
    if !x.is_finite() {
        0.0
    } else if x < low || x > high {
        x.clamp(low, high)
    } else {
        x
    }
}

#[inline(never)]
pub fn overflow_event(kind: u32, at: &'static Location<'static>) {
    eprintln!("overflow {kind} at {at}");
}

/// Prints at most 10,000 bytes of the value.
pub struct LimitedDisplay<T>(pub T);
struct LimitedWriter<'a, 'b> {
    out: &'a mut Formatter<'b>,
    remaining: usize,
}
impl Write for LimitedWriter<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.remaining == 0 {
            return Ok(());
        }
        let (prefix, left) = if let Some(left) = self.remaining.checked_sub(text.len()) {
            (text, left)
        } else {
            let mut end = self.remaining;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            (&text[..end], 0)
        };
        self.remaining = left;
        self.out.write_str(prefix)
    }
}
impl<T: Display> Display for LimitedDisplay<T> {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut w = LimitedWriter { out: f, remaining: 10_000 };
        write!(w, "{}", self.0)?;
        if w.remaining == 0 { w.out.write_str("[...]") } else { Ok(()) }
    }
}
impl<T: fmt::Debug> fmt::Debug for LimitedDisplay<T> {
    #[inline(never)]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut w = LimitedWriter { out: f, remaining: 10_000 };
        write!(w, "{:?}", self.0)?;
        if w.remaining == 0 { w.out.write_str("[...]") } else { Ok(()) }
    }
}
