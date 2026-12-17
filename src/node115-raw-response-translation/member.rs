//! Object framing in the forwarded response decoder at 0x1707010.
use node115_json_string_scanner::{Output, scan};
use std::borrow::Cow;

#[derive(Debug, PartialEq, Eq)]
pub enum Member<'a> {
    /// Opening brace absent. The type-error helper has not run.
    BeforeTypeError {
        cursor: usize,
    },
    /// The closing brace is still in the input.
    End {
        cursor: usize,
    },
    /// Immediately after the colon, before 0x17061f0 reads the value.
    Value {
        key: Cow<'a, [u8]>,
        cursor: usize,
    },
    Syntax {
        code: u64,
        cursor: usize,
        line: u64,
        column: u64,
    },
    StringError {
        code: u64,
        cursor: usize,
    },
    InvalidCursor,
}

pub(crate) fn skip(input: &[u8], mut at: usize) -> usize {
    while matches!(input.get(at), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        at += 1;
    }
    at
}

fn syntax(input: &[u8], cursor: usize, code: u64) -> Member<'_> {
    let peek = (cursor + 1).min(input.len());
    let (line, column) = node115_json_error_position::position(input, peek).unwrap();
    Member::Syntax {
        code,
        cursor,
        line,
        column,
    }
}

/// Start with the wrapper's fresh reader and initial depth budget of 128.
pub fn first(input: &[u8]) -> Member<'_> {
    let cursor = skip(input, 0);
    match input.get(cursor) {
        None => syntax(input, cursor, 5),
        Some(b'{') => read(input, cursor + 1, true),
        _ => Member::BeforeTypeError { cursor },
    }
}

/// Resume at the cursor returned by a successful member value reader.
pub fn after_value(input: &[u8], cursor: usize) -> Member<'_> {
    if cursor > input.len() {
        return Member::InvalidCursor;
    }
    read(input, cursor, false)
}

pub(crate) fn read(input: &[u8], start: usize, first: bool) -> Member<'_> {
    let mut cursor = skip(input, start);
    match input.get(cursor) {
        None => return syntax(input, cursor, 3),
        Some(b'}') => return Member::End { cursor },
        _ if first => (),
        Some(b',') => {
            cursor = skip(input, cursor + 1);
            match input.get(cursor) {
                None => return syntax(input, cursor, 5),
                Some(b'}') => return syntax(input, cursor, 21),
                _ => (),
            }
        }
        _ => return syntax(input, cursor, 8),
    }
    if input[cursor] != b'"' {
        return syntax(input, cursor, 17);
    }
    cursor += 1;
    let content_start = cursor;
    let mut scratch = Vec::new();
    let key = match scan(input, &mut cursor, &mut scratch) {
        Ok(Output::Borrowed(_)) => Cow::Borrowed(&input[content_start..cursor - 1]),
        Ok(Output::Scratch(bytes)) => Cow::Owned(bytes.to_vec()),
        Err(error) => {
            return Member::StringError {
                code: error.code,
                cursor,
            };
        }
    };
    cursor = skip(input, cursor);
    match input.get(cursor) {
        Some(b':') => Member::Value {
            key,
            cursor: cursor + 1,
        },
        None => syntax(input, cursor, 3),
        _ => syntax(input, cursor, 6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_two_keys_and_leave_close_unconsumed() {
        let buf = br#" {"result":0, "err\u006fr" :1}"#;
        let Member::Value {
            key: Cow::Borrowed(b"result"),
            cursor,
        } = first(buf)
        else {
            panic!()
        };
        assert_eq!(buf[cursor], b'0');
        let Member::Value {
            key: Cow::Owned(key),
            cursor,
        } = after_value(buf, cursor + 1)
        else {
            panic!()
        };
        assert_eq!(key, b"error");
        assert_eq!(buf[cursor], b'1');
        assert_eq!(
            after_value(buf, cursor + 1),
            Member::End {
                cursor: buf.len() - 1
            }
        );
        assert_eq!(after_value(buf, usize::MAX), Member::InvalidCursor);
    }

    #[test]
    fn byte_keys_and_scanner_precedence() {
        assert_eq!(
            first(b"{\"\xff\": "),
            Member::Value {
                key: Cow::Borrowed(&[255]),
                cursor: 5
            }
        );
        assert!(matches!(first(br#"{"\q"}"#), Member::StringError { .. }));
        assert_eq!(
            after_value(b",\n}", 0),
            Member::Syntax {
                code: 21,
                cursor: 2,
                line: 2,
                column: 1
            }
        );
        assert_eq!(
            first(b"{\n"),
            Member::Syntax {
                code: 3,
                cursor: 2,
                line: 2,
                column: 0
            }
        );
    }
}
