use std::fmt::{self, Display};
mod marker;
use marker::Marker;

pub struct Encoding {
    offset: u64,
    width: Option<u8>,
}

impl From<std::str::Utf8Error> for Encoding {
    fn from(error: std::str::Utf8Error) -> Self {
        Self {
            offset: error.valid_up_to() as u64,
            width: error.error_len().map(|n| n as u8),
        }
    }
}

impl Display for Encoding {
    #[inline(always)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.width {
            Some(n) => write!(
                f,
                "invalid utf-8 sequence of {} bytes from index {}",
                n, self.offset
            ),
            None => write!(
                f,
                "incomplete utf-8 byte sequence from index {}",
                self.offset
            ),
        }
    }
}

pub enum Failure {
    Header(std::io::Error),
    Payload(std::io::Error),
    Unexpected(Marker),
    Range,
    Count(u32),
    Other(String),
    Description(String),
    Encoding(Encoding),
    Depth,
}

impl Display for Failure {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(e) => write!(f, "IO error while reading marker: {e}"),
            Self::Payload(e) => write!(f, "IO error while reading data: {e}"),
            Self::Unexpected(m) => write!(f, "wrong msgpack marker {m:?}"),
            Self::Range => f.write_str("numeric cast found out of range"),
            &Self::Count(n) => write!(f, "array had incorrect length, expected {}", n),
            Self::Other(s) => write!(f, "uncategorized error: {s}"),
            Self::Description(s) => f.write_str(s),
            Self::Encoding(e) => write!(f, "string found to be invalid utf8: {e}"),
            Self::Depth => f.write_str("depth limit exceeded"),
        }
    }
}

// The packet stages the licensed marker module beside this probe.
fn main() {
    use Failure::*;
    let invalid = std::hint::black_box([0xfe]);
    let partial = std::hint::black_box([0xe2]);
    for failure in [
        Header(std::io::ErrorKind::UnexpectedEof.into()),
        Payload(std::io::ErrorKind::UnexpectedEof.into()),
        Unexpected(Marker::Null),
        Range,
        Count(0),
        Count(u32::MAX),
        Other("sample".into()),
        Description("direct".into()),
        Encoding(std::str::from_utf8(&invalid).unwrap_err().into()),
        Encoding(std::str::from_utf8(&partial).unwrap_err().into()),
        Depth,
    ] {
        println!("{}", std::hint::black_box(failure));
    }
}
