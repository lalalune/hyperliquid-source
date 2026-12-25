//! Independent probe: Debug text of a signed perp size, Szi(value, Perp).
//! MIT. Written for the node #115 comparison of 0x42167b0 (196 bytes).
use std::fmt;
use std::hint::black_box;

/// Signed perp size.
pub struct PerpSzi(pub i64);

const NAME: &str = "Szi";
static KIND: &str = "Perp";

impl fmt::Debug for PerpSzi {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = NAME;
        write!(f, "{}({}", name, { self.0 })?;
        write!(f, ", {}", KIND)?;
        write!(f, ")")
    }
}

fn main() {
    black_box(&PerpSzi(black_box(1)) as &dyn fmt::Debug);
}
