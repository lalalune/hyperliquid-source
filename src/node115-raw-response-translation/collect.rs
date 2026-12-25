//! Forwarded object entries through the call to 0x1751380.
use crate::member::{self, Member};
use crate::value::{self, Stop, Value};
use std::borrow::Cow;

pub type Entries<'a> = Vec<(Cow<'a, [u8]>, Content<'a>)>;

#[derive(Debug, PartialEq, Eq)]
pub enum Content<'a> {
    Scalar(Value<'a>),
    Unsigned(u64),
    Signed(i64),
    /// Binary64 payload, preserving negative zero.
    FloatBits(u64),
    Array(Vec<Content<'a>>),
    Object(Entries<'a>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Unexpected {
    Sequence,
    Bool(bool),
    Null,
    String,
    Number,
}

impl Unexpected {
    /// Reconstruct the message body before position attachment at 0x17009a1.
    /// String and number payloads are already erased by the collection boundary.
    pub fn type_message(&self) -> Option<String> {
        use crate::expected::{Expected, ExpectedResponse};
        let actual = match self {
            Self::Sequence => "sequence",
            Self::Null => "null",
            Self::Bool(true) => "boolean `true`",
            Self::Bool(false) => "boolean `false`",
            Self::String | Self::Number => return None,
        };
        Some(format!(
            "invalid type: {actual}, expected {}",
            Expected(&ExpectedResponse)
        ))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Halt {
    /// Non-object response at the native type diagnostic call.
    BeforeTypeError {
        kind: Unexpected,
        cursor: usize,
    },
    Value(Stop),
    /// Decimal continuation entry if a digit count exceeds the i32 model.
    BeforeFloat {
        negative: bool,
        magnitude: u64,
        cursor: usize,
    },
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
            Member::BeforeTypeError { cursor } => return Err(non_object(input, cursor)),
            Member::Syntax { code, cursor, .. } | Member::StringError { code, cursor } => {
                return Err(Halt::Value(Stop::Syntax { code, cursor }));
            }
            Member::InvalidCursor => return Err(Halt::Value(Stop::InvalidCursor)),
        };
        let (content, end) = item(input, cursor, remaining)?;
        rows.push((key, content));
        next = member::after_value(input, end);
    }
}

// 0x1707681 calls 0x17006b0 only after excluding EOF and an opening
// brace. A sequence is diagnosed on sight. Scalars must parse first.
fn non_object(input: &[u8], cursor: usize) -> Halt {
    let (kind, cursor) = match value::read(input, cursor) {
        Err(Stop::BeforeContainer { cursor }) => (Unexpected::Sequence, cursor),
        Err(Stop::BeforeNumber { negative, cursor }) => match integer(input, cursor, negative) {
            Ok((_, end)) => (Unexpected::Number, end),
            Err(error) => return error,
        },
        Err(stop) => return Halt::Value(stop),
        Ok((Value::Bool(b), end)) => (Unexpected::Bool(b), end),
        Ok((Value::Null, end)) => (Unexpected::Null, end),
        Ok((Value::Bytes(_), end)) => (Unexpected::String, end),
    };
    Halt::BeforeTypeError { kind, cursor }
}

/// A RawValue string starts its own parser at 0x1700d90. Its trailing
/// bytes are checked independently of the enclosing response.
pub(crate) fn raw_document(input: &[u8]) -> Result<Content<'_>, Halt> {
    let (value, end) = item(input, 0, 128)?;
    let cursor = member::skip(input, end);
    if cursor != input.len() {
        return Err(Halt::Value(Stop::Syntax { code: 22, cursor }));
    }
    Ok(value)
}

fn item(input: &[u8], cursor: usize, remaining: u8) -> Result<(Content<'_>, usize), Halt> {
    Ok(match value::read(input, cursor) {
        Ok((scalar, end)) => (Content::Scalar(scalar), end),
        Err(Stop::BeforeContainer { cursor }) => {
            if remaining == 1 {
                return Err(Halt::Value(Stop::Syntax { code: 24, cursor }));
            }
            if input[cursor] == b'[' {
                return array(input, cursor + 1, remaining - 1);
            }
            let first = member::read(input, cursor + 1, true);
            let (members, close) = object(input, first, remaining - 1)?;
            // 0x1700a10 consumes the inner close before returning tag 21.
            (Content::Object(members), close + 1)
        }
        Err(Stop::BeforeNumber { negative, cursor }) => return integer(input, cursor, negative),
        Err(stop) => return Err(Halt::Value(stop)),
    })
}

// 0x1700040 enters with the sign consumed. The first byte is read even
// on failure, but the second digit of a leading zero is only peeked.
fn integer(input: &[u8], mut cursor: usize, negative: bool) -> Result<(Content<'_>, usize), Halt> {
    let syntax = |code, cursor| Halt::Value(Stop::Syntax { code, cursor });
    let Some(&first) = input.get(cursor) else {
        return Err(syntax(5, cursor));
    };
    cursor += 1;
    if !first.is_ascii_digit()
        || (first == b'0' && input.get(cursor).is_some_and(u8::is_ascii_digit))
    {
        return Err(syntax(13, cursor));
    }
    let mut magnitude = u64::from(first - b'0');
    accumulate(input, &mut cursor, &mut magnitude);
    if matches!(input.get(cursor), Some(b'0'..=b'9' | b'.' | b'e' | b'E')) {
        return decimal(input, cursor, negative, magnitude);
    }

    // 0x16ffd69 tests the sign flag of the negated word, including MIN.
    let value = if !negative {
        Content::Unsigned(magnitude)
    } else if (1..=1u64 << 63).contains(&magnitude) {
        Content::Signed(magnitude.wrapping_neg() as i64)
    } else {
        Content::FloatBits((-(magnitude as f64)).to_bits())
    };
    Ok((value, cursor))
}

// Both loops stop before the first digit that cannot be appended.
fn accumulate(input: &[u8], cursor: &mut usize, magnitude: &mut u64) {
    while let Some(&digit @ b'0'..=b'9') = input.get(*cursor) {
        let Some(next) = magnitude
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(digit - b'0')))
        else {
            break;
        };
        *magnitude = next;
        *cursor += 1;
    }
}

fn decimal(
    input: &[u8],
    mut cursor: usize,
    negative: bool,
    mut magnitude: u64,
) -> Result<(Content<'_>, usize), Halt> {
    let boundary = Halt::BeforeFloat {
        negative,
        magnitude,
        cursor,
    };
    // 0x5c51b90 counts skipped integer places. After the point,
    // 0x5c50e60 retries accumulation with the retained prefix.
    let start = cursor;
    while input.get(cursor).is_some_and(u8::is_ascii_digit) {
        cursor += 1;
    }
    let Ok(mut scale) = i32::try_from(cursor - start) else {
        return Err(boundary);
    };
    if input.get(cursor) == Some(&b'.') {
        cursor += 1;
        match input.get(cursor) {
            None => return Err(Halt::Value(Stop::Syntax { code: 5, cursor })),
            Some(b'0'..=b'9') => {}
            _ => return Err(Halt::Value(Stop::Syntax { code: 13, cursor })),
        }
        let point = cursor;
        accumulate(input, &mut cursor, &mut magnitude);
        let Ok(places) = i32::try_from(point as i64 - cursor as i64) else {
            return Err(boundary);
        };
        scale += places;
        // 0x5c52460 consumes excess fractional digits without rounding.
        while input.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
    }
    if matches!(input.get(cursor), Some(b'e' | b'E')) {
        exponent(input, cursor, negative, magnitude, scale)
    } else {
        scaled(magnitude, scale, negative, cursor)
    }
}

// 0x1700420 consumes the first exponent byte even when it is invalid.
// The overflow tail at 0x5c525c0 can return zero without scaling.
fn exponent(
    input: &[u8],
    mut cursor: usize,
    negative: bool,
    magnitude: u64,
    scale: i32,
) -> Result<(Content<'_>, usize), Halt> {
    cursor += 1;
    let subtract = input.get(cursor) == Some(&b'-');
    if matches!(input.get(cursor), Some(b'+' | b'-')) {
        cursor += 1;
    }
    let Some(&first) = input.get(cursor) else {
        return Err(Halt::Value(Stop::Syntax { code: 5, cursor }));
    };
    cursor += 1;
    if !first.is_ascii_digit() {
        return Err(Halt::Value(Stop::Syntax { code: 13, cursor }));
    }
    let mut power = i32::from(first - b'0');
    while let Some(&digit @ b'0'..=b'9') = input.get(cursor) {
        cursor += 1;
        let Some(n) = power
            .checked_mul(10)
            .and_then(|n| n.checked_add(i32::from(digit - b'0')))
        else {
            if !subtract && magnitude != 0 {
                return Err(Halt::Value(Stop::Syntax { code: 14, cursor }));
            }
            while input.get(cursor).is_some_and(u8::is_ascii_digit) {
                cursor += 1;
            }
            return scaled(0, 0, negative, cursor);
        };
        power = n;
    }
    scaled(
        magnitude,
        scale.saturating_add(if subtract { -power } else { power }),
        negative,
        cursor,
    )
}

// 0x1700535 rounds the integer before scaling. Generate the correctly
// rounded powers once, independently of the relocated table at 0x945558.
fn scaled<'a>(
    magnitude: u64,
    mut scale: i32,
    negative: bool,
    cursor: usize,
) -> Result<(Content<'a>, usize), Halt> {
    static POWERS: std::sync::LazyLock<[f64; 309]> =
        std::sync::LazyLock::new(|| std::array::from_fn(|i| format!("1e{i}").parse().unwrap()));
    let mut value = magnitude as f64;
    while scale < -308 && value != 0.0 {
        value /= 1e308;
        scale += 308;
    }
    if value != 0.0 {
        if scale < 0 {
            value /= POWERS[(-scale) as usize];
        } else if scale <= 308 {
            value *= POWERS[scale as usize];
        }
        if scale > 308 || value.is_infinite() {
            return Err(Halt::Value(Stop::Syntax { code: 14, cursor }));
        }
    }
    let signed = if negative { -value } else { value };
    Ok((Content::FloatBits(signed.to_bits()), cursor))
}

// 0x1705620 checks the terminator before requiring a comma. Once a comma
// has been consumed, EOF and the terminator are both errors.
fn array(input: &[u8], mut cursor: usize, remaining: u8) -> Result<(Content<'_>, usize), Halt> {
    let mut values = Vec::new();
    let syntax = |code, cursor| Halt::Value(Stop::Syntax { code, cursor });
    loop {
        cursor = member::skip(input, cursor);
        match input.get(cursor) {
            None => return Err(syntax(2, cursor)),
            Some(b']') => return Ok((Content::Array(values), cursor + 1)),
            _ if values.is_empty() => {}
            Some(b',') => {
                cursor = member::skip(input, cursor + 1);
                if input.get(cursor) == Some(&b']') {
                    return Err(syntax(21, cursor));
                }
            }
            _ => return Err(syntax(7, cursor)),
        }
        let (value, end) = item(input, cursor, remaining)?;
        values.push(value);
        cursor = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outer_type_messages() {
        for (input, cursor, actual) in [
            (" [", 1, "sequence"),
            ("null!", 4, "null"),
            ("true", 4, "boolean `true`"),
            (" false", 6, "boolean `false`"),
        ] {
            let Err(Halt::BeforeTypeError { kind, cursor: end }) =
                before_selection(input.as_bytes())
            else {
                panic!("expected a type diagnostic for {input}");
            };
            assert_eq!(end, cursor);
            let body = kind.type_message().unwrap();
            assert_eq!(
                body,
                format!("invalid type: {actual}, expected struct JsonRpcResponse")
            );
            println!("RPC {body}");
        }
        for input in ["tru", "nulx", "fals", ""] {
            assert!(matches!(
                before_selection(input.as_bytes()),
                Err(Halt::Value(_))
            ));
        }
        assert!(before_selection(b"{}").is_ok());
        assert_eq!(Unexpected::String.type_message(), None);
        assert_eq!(Unexpected::Number.type_message(), None);
    }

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
                &br#"{"x":-01}"#[..],
                Stop::Syntax {
                    code: 13,
                    cursor: 7,
                },
            ),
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

    #[test]
    fn arrays_share_container_budget_and_preserve_sequence() {
        let input = br#"{"x":[[],{"a":true},null]}"#;
        let (rows, close) = before_selection(input).unwrap();
        assert_eq!(close, input.len() - 1);
        assert!(
            matches!(&rows[0].1,Content::Array(v) if matches!(v.as_slice(),
            [Content::Array(a), Content::Object(b), Content::Scalar(Value::Null)]
            if a.is_empty() && b.len()==1))
        );
        for (suffix, code, at) in [
            ("[ ", 2, 2),
            ("[null x", 7, 6),
            ("[null, ", 5, 7),
            ("[null, ]", 21, 7),
            ("[,]", 10, 1),
        ] {
            let buf = format!("{{\"x\":{suffix}");
            assert_eq!(
                before_selection(buf.as_bytes()),
                Err(Halt::Value(Stop::Syntax {
                    code,
                    cursor: 5 + at
                }))
            );
        }
    }

    #[test]
    fn integer_boundaries_in_array() {
        let (rows, _) = before_selection(
            br#"{"id":[-0,0,-9223372036854775808,-9223372036854775809,18446744073709551615]}"#,
        )
        .unwrap();
        assert_eq!(
            rows[0].1,
            Content::Array(vec![
                Content::FloatBits(1 << 63),
                Content::Unsigned(0),
                Content::Signed(i64::MIN),
                Content::FloatBits(0xc3e0000000000000),
                Content::Unsigned(u64::MAX)
            ])
        );
    }

    #[test]
    fn decimal_continuations_in_arrays() {
        let (rows, _) = before_selection(
            br#"{"id":[-0.000,12.50e-1,18446744073709551616,1844674407370955161600.9e-2]}"#,
        )
        .unwrap();
        let rounded = Content::FloatBits(0x43f0000000000000);
        assert_eq!(
            rows[0].1,
            Content::Array(vec![
                Content::FloatBits(1 << 63),
                Content::FloatBits(1.25f64.to_bits()),
                rounded,
                Content::FloatBits(0x43f0000000000000)
            ])
        );
        for (input, code) in [(&br#"{"a":1."#[..], 5), (br#"{"a":1.e0}"#, 13)] {
            assert_eq!(
                before_selection(input),
                Err(Halt::Value(Stop::Syntax { code, cursor: 7 }))
            );
        }
    }

    #[test]
    fn forwarded_exponent_limits() {
        let (rows, _) =
            before_selection(br#"{"a":[-0E21474836489,5e-324,-1e-999999999999]}"#).unwrap();
        assert_eq!(
            rows[0].1,
            Content::Array(vec![
                Content::FloatBits(1 << 63),
                Content::FloatBits(1),
                Content::FloatBits(1 << 63)
            ])
        );
        for (input, code, cursor) in [
            (&br#"{"a":1e+"#[..], 5, 8),
            (br#"{"a":1e-}"#, 13, 9),
            (br#"{"a":2E308}"#, 14, 10),
            (br#"{"a":1e214748364899}"#, 14, 17),
        ] {
            assert_eq!(
                before_selection(input),
                Err(Halt::Value(Stop::Syntax { code, cursor }))
            );
        }
    }
}
