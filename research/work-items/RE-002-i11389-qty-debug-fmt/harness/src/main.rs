//! Stand-in source for the node 115 quantity formatter that writes NAME(value).
//! The name reaches the formatter as a runtime str, the value as a u64 temporary, and the closing
//! parenthesis is written separately. The real macro and type names are not established.
use std::fmt;

pub struct Wei(pub u64);

impl Wei {
    pub fn name() -> &'static str {
        "Wei"
    }
    pub fn raw(&self) -> u64 {
        self.0
    }
}

impl fmt::Debug for Wei {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}({}", Self::name(), self.raw())?;
        f.write_str(")")
    }
}

#[inline(never)]
pub fn show(a: Wei, b: Wei) -> String {
    format!("{:?} {:?}", a, b)
}

#[inline(never)]
pub fn show2(a: Wei) -> String {
    format!("x {:?}", a)
}

fn main() {
    let n = std::env::args().count() as u64;
    println!("{} {}", show(Wei(n), Wei(3)), show2(Wei(7)));
}
