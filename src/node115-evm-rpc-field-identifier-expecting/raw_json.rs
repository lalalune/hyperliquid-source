//! RawValue path from buffered RPC error data, node #115.
#![forbid(unsafe_code)]
#[path = "data_map.rs"]
pub mod visitor;
use visitor::data::Data;

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Error discriminant and byte prefix passed to the position helper.
    Syntax(u8, usize),
    /// A recognized branch outside the implemented subset.
    Unsupported(usize),
}

pub struct Cursor<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}
impl<'a> Cursor<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }
    pub(crate) fn peek(&mut self) -> Option<u8> {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
        self.bytes.get(self.pos).copied()
    }
    pub(crate) fn at_next(&self, code: u8) -> ParseError {
        ParseError::Syntax(code, (self.pos + 1).min(self.bytes.len()))
    }
    pub fn literal(&mut self) -> Result<Data, ParseError> {
        let (word, value): (&[u8], _) = match self.peek() {
            Some(b'n') => (b"null", Data::Null),
            Some(b'f') => (b"false", Data::Bool(false)),
            Some(b't') => (b"true", Data::Bool(true)),
            Some(b'[' | b'{' | b'"' | b'-' | b'0'..=b'9') => {
                return Err(ParseError::Unsupported(self.pos))
            }
            Some(_) => return Err(self.at_next(10)),
            None => return Err(self.at_next(5)),
        };
        for &expected in word {
            let byte = *self
                .bytes
                .get(self.pos)
                .ok_or(ParseError::Syntax(5, self.pos))?;
            self.pos += 1;
            if byte != expected {
                return Err(ParseError::Syntax(9, self.pos));
            }
        }
        Ok(value)
    }
    pub fn finish(mut self, value: Data) -> Result<Data, ParseError> {
        if self.peek().is_some() {
            Err(self.at_next(22))
        } else {
            Ok(value)
        }
    }
}
#[inline(never)]
pub fn parse(text: &str) -> Result<Data, ParseError> {
    let mut cursor = Cursor::new(text);
    let value = cursor.literal()?;
    cursor.finish(value)
}
