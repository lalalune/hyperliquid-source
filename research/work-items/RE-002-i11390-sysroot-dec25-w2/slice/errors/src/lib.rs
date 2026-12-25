//! `Debug` of `core::array::TryFromSliceError` as part of an error enum, like the one that #115 calls it from.
use std::{array::TryFromSliceError, fmt, hint::black_box};

/// `Display` prints a reference to the slice error, which instantiates `<&TryFromSliceError as Display>::fmt` next to
/// `<&TryFromSliceError as Debug>::fmt`. ThinLTO then imports core's `Display` together with its declaration of
/// `Formatter::pad`, whose inferred attributes say that the formatter is only read.
#[derive(Debug)]
pub enum Error {
    Message(String),
    Slice(TryFromSliceError),
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Message(text) => f.write_str(text),
            Error::Slice(error) => write!(f, "{error}"),
        }
    }
}

pub fn run() {
    let bytes = black_box(&[0u8; 3][..]);
    let error = match <[u8; 4]>::try_from(bytes) {
        Ok(word) => Error::Message(format!("{word:?}")),
        Err(error) => Error::Slice(error),
    };
    println!("{error} {error:?}");
}
