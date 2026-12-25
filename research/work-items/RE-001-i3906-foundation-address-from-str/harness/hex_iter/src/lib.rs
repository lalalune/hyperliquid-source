#![forbid(unsafe_code)]

use std::fmt;
use std::slice;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FromHexError {
    InvalidHexCharacter(char, usize),
    InvalidHexLength,
}

impl fmt::Display for FromHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            FromHexError::InvalidHexCharacter(ch, idx) => {
                write!(f, "Invalid character '{}' at position {}", ch, idx)
            }
            FromHexError::InvalidHexLength => write!(f, "Invalid string length"),
        }
    }
}

impl std::error::Error for FromHexError {}

pub struct FromHexIter<'a> {
    err: bool,
    _input: &'a str,
    iter: slice::Iter<'a, u8>,
    idx: usize,
}

impl<'a> FromHexIter<'a> {
    #[inline]
    pub fn new(input: &'a str) -> Self {
        Self {
            err: false,
            _input: input,
            iter: input.as_bytes().iter(),
            idx: 0,
        }
    }
}

impl<'a> Iterator for FromHexIter<'a> {
    type Item = Result<u8, FromHexError>;

    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.err {
            return None;
        }
        let b1 = *self.iter.next()?;
        self.idx += 1;
        let b2 = match self.iter.next() {
            Some(&b) => {
                self.idx += 1;
                b
            }
            None => {
                self.err = true;
                return Some(Err(FromHexError::InvalidHexLength));
            }
        };
        let d1 = match (b1 as char).to_digit(16) {
            Some(v) => v as u8,
            None => {
                self.err = true;
                return Some(Err(FromHexError::InvalidHexCharacter(
                    b1 as char,
                    self.idx - 2,
                )));
            }
        };
        let d2 = match (b2 as char).to_digit(16) {
            Some(v) => v as u8,
            None => {
                self.err = true;
                return Some(Err(FromHexError::InvalidHexCharacter(
                    b2 as char,
                    self.idx - 1,
                )));
            }
        };
        Some(Ok((d1 << 4) | d2))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H160(pub [u8; 20]);

impl FromStr for H160 {
    type Err = FromHexError;

    fn from_str(input: &str) -> std::result::Result<Self, Self::Err> {
        let input = input.strip_prefix("0x").unwrap_or(input);
        let mut iter = FromHexIter::new(input);
        let mut result = [0u8; 20];
        for byte in result.as_mut() {
            *byte = iter.next().ok_or(FromHexError::InvalidHexLength)??;
        }
        if iter.next().is_some() {
            return Err(FromHexError::InvalidHexLength);
        }
        Ok(H160(result))
    }
}
