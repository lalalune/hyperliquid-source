//! Forwarded response content at 0x17061f0, before alternative selection.
use crate::member::skip;
use node115_json_string_scanner::{Output, scan};
use std::borrow::Cow;

#[derive(Debug, PartialEq, Eq)]
pub enum Value<'a> {
    Bool(bool),
    Null,
    Bytes(Cow<'a, [u8]>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    InvalidCursor,
    Syntax { code: u64, cursor: usize },
    BeforeNumber { negative: bool, cursor: usize },
    BeforeContainer { cursor: usize },
}

/// Read from a member's post-colon cursor. Delimiters belong to the caller.
/// Syntax errors expose reader state before error formatting.
pub fn read(input: &[u8], cursor: usize) -> Result<(Value<'_>, usize), Stop> {
    if cursor > input.len() {
        return Err(Stop::InvalidCursor);
    }
    let mut cursor = skip(input, cursor);
    let (suffix, value): (&[u8], _) = match input.get(cursor) {
        Some(b'f') => (b"alse", Value::Bool(false)),
        Some(b't') => (b"rue", Value::Bool(true)),
        Some(b'n') => (b"ull", Value::Null),
        Some(b'"') => {
            cursor += 1;
            let start = cursor;
            let mut scratch = Vec::new();
            let bytes = match scan(input, &mut cursor, &mut scratch) {
                Ok(Output::Borrowed(_)) => Cow::Borrowed(&input[start..cursor - 1]),
                Ok(Output::Scratch(_)) => Cow::Owned(scratch),
                Err(e) => {
                    return Err(Stop::Syntax {
                        code: e.code,
                        cursor,
                    });
                }
            };
            return Ok((Value::Bytes(bytes), cursor));
        }
        Some(b'-' | b'0'..=b'9') => {
            let negative = input[cursor] == b'-';
            return Err(Stop::BeforeNumber {
                negative,
                cursor: cursor + usize::from(negative),
            });
        }
        Some(b'[' | b'{') => return Err(Stop::BeforeContainer { cursor }),
        Some(_) => return Err(Stop::Syntax { code: 10, cursor }),
        None => return Err(Stop::Syntax { code: 5, cursor }),
    };
    cursor += 1;
    for expected in suffix {
        let actual = input.get(cursor).ok_or(Stop::Syntax { code: 5, cursor })?;
        cursor += 1;
        if actual != expected {
            return Err(Stop::Syntax { code: 9, cursor });
        }
    }
    Ok((value, cursor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::member::{self, Member};

    #[test]
    fn from_colon_to_separator() {
        let buf = br#"{"x": true,"x":"\u0000"}"#;
        let Member::Value { cursor, .. } = member::first(buf) else {
            panic!()
        };
        let (v, next) = read(buf, cursor).unwrap();
        assert_eq!(v, Value::Bool(true));
        let Member::Value { cursor, .. } = member::after_value(buf, next) else {
            panic!()
        };
        let (v, end) = read(buf, cursor).unwrap();
        assert!(matches!(v,Value::Bytes(Cow::Owned(bytes)) if bytes == [0]));
        assert_eq!(end, buf.len() - 1);
    }

    #[test]
    fn mismatch_consumes_one_byte_and_eof_consumes_none() {
        assert_eq!(read(b"falX!", 0), Err(Stop::Syntax { code: 9, cursor: 4 }));
        assert_eq!(read(b"fal", 0), Err(Stop::Syntax { code: 5, cursor: 3 }));
        assert_eq!(read(b"nullx", 0), Ok((Value::Null, 4)));
        assert_eq!(read(b"", usize::MAX), Err(Stop::InvalidCursor));
    }
}
