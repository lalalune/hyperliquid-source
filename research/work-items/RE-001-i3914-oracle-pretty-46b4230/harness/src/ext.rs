#![forbid(unsafe_code)]

use std::fmt;

#[derive(Debug)]
#[repr(C)]
pub struct ErrorImpl {
    pub code: ErrorCode,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug)]
pub struct Error(pub Box<ErrorImpl>);

pub enum ErrorCode {
    Message(Box<str>),
    Io(std::io::Error),
    EofWhileParsingList,
    EofWhileParsingObject,
    EofWhileParsingString,
    EofWhileParsingValue,
    ExpectedColon,
    ExpectedListCommaOrEnd,
    ExpectedObjectCommaOrEnd,
    ExpectedSomeIdent,
    ExpectedSomeValue,
    InvalidEscape,
    InvalidNumber,
    NumberOutOfRange,
    InvalidUnicodeCodePoint,
    ControlCharacterWhileParsingString,
    LoneLeadingSurrogateInHexEscape,
    TrailingComma,
    TrailingCharacters,
    UnexpectedEndOfHexEscape,
    KeyMustBeAString,
    RecursionLimitExceeded,
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ErrorCode")
    }
}

impl Error {
    #[cold]
    #[inline(never)]
    pub fn syntax(code: ErrorCode, line: usize, column: usize) -> Self {
        Error(Box::new(ErrorImpl { code, line, column }))
    }

    #[cold]
    #[inline(never)]
    pub fn io(err: std::io::Error) -> Self {
        Error(Box::new(ErrorImpl {
            code: ErrorCode::Io(err),
            line: 0,
            column: 0,
        }))
    }
}
