use std::error::Error;
use std::fmt;

#[derive(Debug)]
struct ParityError(u32);

impl fmt::Display for ParityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid parity: {}", self.0)
    }
}

impl Error for ParityError {}

#[derive(Debug)]
enum ProbeError {
    E00,
    E01,
    E02,
    E03,
    E04,
    E05,
    E06,
    E07,
    E08,
    E09,
    InvalidParity(ParityError),
    E11,
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl Error for ProbeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidParity(child) => Some(child),
            _ => None,
        }
    }
}

#[inline(never)]
fn erase<T: Error + 'static>(value: &T) -> &dyn Error {
    value
}

fn main() {
    std::hint::black_box(erase::<ProbeError> as fn(&ProbeError) -> &dyn Error);
}
