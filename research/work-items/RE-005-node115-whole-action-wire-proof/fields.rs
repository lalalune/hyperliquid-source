extern crate scalar;
use std::fmt::{self, Display, Formatter, Write};

pub use scalar::Hash20;
pub struct Address(pub Hash20);

impl Display for Address {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

#[repr(u8)]
pub enum Failure {
    Token,
    Collateral,
    Balance,
    Cap,
    Utilization,
    Supply,
    Borrow,
    Minimum,
    Spot,
    Operations,
    Forbidden,
    Index,
}

pub fn other(code: &Failure, sink: &mut &mut dyn Write) -> fmt::Result {
    use Failure::*;
    match code {
        Token => sink.write_str("Invalid token"),
        Collateral => sink.write_str("Insufficient collateral for operation"),
        Balance => sink.write_str("Insufficient balance"),
        Cap => sink.write_str("Exceeded cap for asset"),
        Utilization => sink.write_str("Utilization limit reached for asset"),
        Supply => sink.write_str("Only supplying is enabled"),
        Borrow => sink.write_str("Only borrowable tokens can be supplied"),
        Minimum => {
            let minimum = scalar::Amount(1.0);
            emit(
                sink,
                format_args!("Minimum amount supplied is ${}", minimum),
            )
        }
        Spot => sink.write_str("Insufficient spot balance for operation"),
        Operations => sink.write_str("Too many operations"),
        Forbidden => sink.write_str("Operation not allowed"),
        Index => sink.write_str("Invalid index"),
    }
}

#[inline]
fn emit(sink: &mut &mut dyn Write, args: fmt::Arguments) -> fmt::Result {
    fmt::write(*sink, args)
}
