//! Forwarded object entries through the call to 0x1751380.
use crate::member::{self, Member};
use crate::value::{self, Stop, Value};
use std::borrow::Cow;

pub type Entries<'a> = Vec<(Cow<'a, [u8]>, Content<'a>)>;

#[derive(Debug, PartialEq, Eq)]
pub enum Content<'a> {
    Scalar(Value<'a>),
    Object(Entries<'a>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Halt {
    BeforeTypeError { cursor: usize },
    Value(Stop),
}

/// Return ordered entries and the cursor *on* the outer closing brace.
/// Unsupported values and errors stop at their first detection, before cleanup.
pub fn before_selection(input: &[u8]) -> Result<(Entries<'_>, usize), Halt> {
    object(input, member::first(input), 127)
}

fn object<'a>(
    input: &'a [u8],
    mut next: Member<'a>,
    remaining: u8,
) -> Result<(Entries<'a>, usize), Halt> {
    let mut rows = Vec::new();
    loop {
        let (key, cursor) = match next {
            Member::Value { key, cursor } => (key, cursor),
            Member::End { cursor } => return Ok((rows, cursor)),
            Member::BeforeTypeError { cursor } => return Err(Halt::BeforeTypeError { cursor }),
            Member::Syntax { code, cursor, .. } | Member::StringError { code, cursor } => {
                return Err(Halt::Value(Stop::Syntax { code, cursor }));
            }
            Member::InvalidCursor => return Err(Halt::Value(Stop::InvalidCursor)),
        };
        let (content, end) = match value::read(input, cursor) {
            Ok((scalar, end)) => (Content::Scalar(scalar), end),
            Err(Stop::BeforeContainer { cursor }) => {
                if remaining == 1 {
                    return Err(Halt::Value(Stop::Syntax { code: 24, cursor }));
                }
                if input[cursor] == b'[' {
                    return Err(Halt::Value(Stop::BeforeContainer { cursor }));
                }
                let first = member::read(input, cursor + 1, true);
                let (members, close) = object(input, first, remaining - 1)?;
                // 0x1700a10 consumes the inner close before returning tag 21.
                (Content::Object(members), close + 1)
            }
            Err(stop) => return Err(Halt::Value(stop)),
        };
        rows.push((key, content));
        next = member::after_value(input, end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keep_repeated_keys_and_stop_on_outer_brace() {
        let input = br#" {"a": {"a":false}, "\u0061":null}!"#;
        let (rows, close) = before_selection(input).unwrap();
        assert_eq!(close, input.len() - 2);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0, rows[1].0);
        assert!(matches!(rows[0].0, Cow::Borrowed(_)));
        assert!(matches!(rows[1].0, Cow::Owned(_)));
        assert!(matches!(&rows[0].1,Content::Object(inner) if inner.len()==1));
        assert_eq!(rows[1].1, Content::Scalar(Value::Null));
    }

    #[test]
    fn restore_depth_across_siblings() {
        let mut input = br#"{"k":"#.repeat(125);
        input.extend_from_slice(br#"{"a":{}, "b":{}}"#);
        input.extend_from_slice(&[b'}'; 125]);
        assert_eq!(before_selection(&input).unwrap().1, input.len() - 1);
        for token in [b'[', b'{'] {
            let mut prefix = br#"{"k":"#.repeat(127);
            let cursor = prefix.len();
            prefix.push(token);
            assert_eq!(
                before_selection(&prefix),
                Err(Halt::Value(Stop::Syntax { code: 24, cursor }))
            );
        }
    }

    #[test]
    fn stop_at_first_unhandled_value_or_syntax_error() {
        for (input, stop) in [
            (
                &br#"{"x":-5}"#[..],
                Stop::BeforeNumber {
                    negative: true,
                    cursor: 6,
                },
            ),
            (br#"{"x":[]}"#, Stop::BeforeContainer { cursor: 5 }),
            (
                br#"{"x":{,}}"#,
                Stop::Syntax {
                    code: 17,
                    cursor: 6,
                },
            ),
            (br#"{"x":{}"#, Stop::Syntax { code: 3, cursor: 7 }),
        ] {
            assert_eq!(before_selection(input), Err(Halt::Value(stop)));
        }
    }
}
