use std::fmt::{Formatter, Result};
#[repr(u8)]
pub enum Outcome {
    Question,
    Amount,
    Quote,
    Balance,
    Disallowed,
    Negative,
    Split,
    Internal,
    Unexpected,
    Supply,
}
#[no_mangle]
#[inline(never)]
pub fn outcome(x: &Outcome, f: &mut Formatter) -> Result {
    use Outcome::*;
    match x {
        Question => f.write_str("Invalid question"),
        Amount => f.write_str("Invalid amount"),
        Quote => f.write_str("Insufficient quote token balance"),
        Balance => f.write_str("Insufficient outcome balance"),
        Disallowed => f.write_str("Outcome not in question"),
        Negative => f.write_str("Cannot negate fallback outcome"),
        Split => f.write_str("Cannot split fallback outcome"),
        Internal => f.write_str("Internal"),
        Unexpected => f.write_str("Unexpected"),
        Supply => f.write_str("Outcome already has supply"),
    }
}
