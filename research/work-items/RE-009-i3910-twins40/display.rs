#![forbid(unsafe_code)]
use rmp::encode::ValueWriteError;
use std::fmt::{Display, Formatter, Result};
use std::io;

type WriteError = ValueWriteError<io::Error>;
pub static DISPLAY: fn(&WriteError, &mut Formatter<'_>) -> Result =
    <WriteError as Display>::fmt;
