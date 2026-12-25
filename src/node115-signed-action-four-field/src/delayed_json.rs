//! DelayedAction JSON framing at node #115 VA 0x1f5ab90.
//! read_delayed decodes keys internally. The caller supplies child readers.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Field {
    User,
    Action,
    Id,
    IsFrontend,
    ExpiresAfter,
    Broadcaster,
}

const ORDER: [Field; 6] = [
    Field::User,
    Field::Action,
    Field::Id,
    Field::IsFrontend,
    Field::ExpiresAfter,
    Field::Broadcaster,
];

/// Error discriminants passed to the JSON syntax error constructors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Syntax {
    EofInList = 2,
    EofInObject = 3,
    EofInString = 4,
    EofInValue = 5,
    ExpectedColon = 6,
    ExpectedComma = 7,
    ExpectedObjectComma = 8,
    ExpectedIdent = 9,
    ExpectedValue = 10,
    InvalidEscape = 12,
    InvalidNumber = 13,
    NumberOutOfRange = 14,
    ControlInString = 16,
    KeyMustBeString = 0x11,
    UnpairedSurrogate = 20,
    TrailingComma = 0x15,
    TrailingCharacters = 0x16,
    ExpectedSurrogateEscape = 23,
    RecursionLimit = 0x18,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    Syntax(Syntax),
    InvalidLength(usize),
    Child(Field, E),
    /// Adapter guard for a reader reporting zero or more bytes than available.
    InvalidWidth(Field),
}

fn skip_space(input: &[u8]) -> &[u8] {
    let mut rest = input;
    while let [b' ' | b'\t' | b'\r' | b'\n', tail @ ..] = rest {
        rest = tail;
    }
    rest
}

/// Start immediately after the opening '['. Each child receives the remaining
/// input at its value and returns its consumed byte count. Return the suffix
/// after ']' on success. Even a null expiry requires a slot. Errors describe
/// the first failure and do not expose the native cleanup cursor.
pub fn read_sequence<'a, E>(
    mut input: &'a [u8],
    mut read: impl FnMut(Field, &'a [u8]) -> Result<usize, E>,
) -> Result<&'a [u8], Error<E>> {
    use Error::Syntax as Malformed;
    for (index, field) in ORDER.into_iter().enumerate() {
        input = skip_space(input);
        match input.first() {
            None => return Err(Malformed(Syntax::EofInList)),
            Some(b']') => return Err(Error::InvalidLength(index)),
            _ if index == 0 => {}
            Some(b',') => {
                input = skip_space(&input[1..]);
                match input.first() {
                    None => return Err(Malformed(Syntax::EofInValue)),
                    Some(b']') => return Err(Malformed(Syntax::TrailingComma)),
                    _ => {}
                }
            }
            _ => return Err(Malformed(Syntax::ExpectedComma)),
        }
        let width = read(field, input).map_err(|err| Error::Child(field, err))?;
        if width == 0 || width > input.len() {
            return Err(Error::InvalidWidth(field));
        }
        input = &input[width..];
    }

    // 0x1d77cf0 has a separate comma path after the final child.
    match skip_space(input) {
        [b']', tail @ ..] => Ok(tail),
        [] => Err(Malformed(Syntax::EofInList)),
        [b',', tail @ ..] if skip_space(tail).starts_with(b"]") => {
            Err(Malformed(Syntax::TrailingComma))
        }
        _ => Err(Malformed(Syntax::TrailingCharacters)),
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum MapError<E> {
    Duplicate(Field),
    Reader(E),
}

/// State after successful values in one DelayedAction JSON object.
#[derive(Default)]
pub struct MapFields {
    seen: [bool; 6],
}

impl MapFields {
    /// Supply a decoded key. The callback consumes the colon and value, skipping
    /// an unknown value for None. A duplicate fails before either is consumed.
    /// Stop visiting the object on the first error.
    pub fn visit<E>(
        &mut self,
        key: &[u8],
        read: impl FnOnce(Option<Field>) -> Result<(), E>,
    ) -> Result<(), MapError<E>> {
        let field = match key {
            b"user" => Field::User,
            b"action" => Field::Action,
            b"id" => Field::Id,
            b"is_frontend" => Field::IsFrontend,
            b"expires_after" => Field::ExpiresAfter,
            b"broadcaster" => Field::Broadcaster,
            _ => return read(None).map_err(MapError::Reader),
        };
        let seen = &mut self.seen[field as usize];
        if *seen {
            return Err(MapError::Duplicate(field));
        }
        read(Some(field)).map_err(MapError::Reader)?;
        *seen = true;
        Ok(())
    }

    /// Check required fields in decoder order. The caller defaults an
    /// omitted expiry to absent. An explicit null still counts as seen.
    pub fn finish(self) -> Result<(), Field> {
        for field in ORDER {
            if field != Field::ExpiresAfter && !self.seen[field as usize] {
                return Err(field);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod map_tests {
    use super::*;

    #[test]
    fn null_expiry_is_seen_before_another_value() {
        let mut fields = MapFields::default();
        fields
            .visit(b"expires_after", |field| {
                assert_eq!(field, Some(Field::ExpiresAfter));
                Ok::<_, ()>(())
            })
            .unwrap();
        assert_eq!(
            fields.visit(b"expires_after", |_| panic!("duplicate reader")),
            Err(MapError::<()>::Duplicate(Field::ExpiresAfter))
        );
    }

    #[test]
    fn skipped_values_can_fail_and_unknown_keys_can_repeat() {
        let mut fields = MapFields::default();
        for key in [b"Action", b"Action", b"action"] {
            let expected = (key == b"action").then_some(Field::Action);
            assert_eq!(
                fields.visit(key, |f| {
                    assert_eq!(f, expected);
                    Ok::<_, ()>(())
                }),
                Ok(())
            );
        }
        assert_eq!(
            fields.visit(b"id ", |_| Err("skip")),
            Err(MapError::Reader("skip"))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{read_sequence, Error, Field::*, Syntax::*};

    #[test]
    fn ordered_children_and_suffix() {
        let mut expected = [
            (User, "user"),
            (Action, "[1,2]"),
            (Id, "42"),
            (IsFrontend, "false"),
            (ExpiresAfter, "null"),
            (Broadcaster, "{}"),
        ]
        .into_iter();
        let tail = read_sequence(b" user, [1,2],42,false, null, {} ] next", |field, input| {
            let (want, value) = expected.next().unwrap();
            assert_eq!(field, want);
            assert!(input.starts_with(value.as_bytes()));
            Ok::<_, ()>(value.len())
        });
        assert_eq!(tail, Ok(&b" next"[..]));
        assert_eq!(expected.len(), 0);
    }

    #[test]
    fn required_slots_and_child_error_precedence() {
        for n in 0..6 {
            let prefix = vec!["0"; n].join(",");
            let input = format!("{prefix}]");
            assert_eq!(
                read_sequence(input.as_bytes(), |_, _| Ok::<_, ()>(1)),
                Err(Error::InvalidLength(n))
            );
            let mut calls = 0;
            let err = read_sequence(b"0,0,0,0,0,0,]", |field, _| {
                calls += 1;
                if calls == n + 1 {
                    Err(field)
                } else {
                    Ok(1)
                }
            });
            assert!(matches!(err, Err(Error::Child(a,b)) if a == b));
            assert_eq!(calls, n + 1);
        }
        for width in [0, 3, usize::MAX] {
            assert_eq!(
                read_sequence(b"0]", |_, _| Ok::<_, ()>(width)),
                Err(Error::InvalidWidth(User))
            );
        }
    }

    #[test]
    fn separate_end_helper() {
        for (input, code) in [
            ("0", EofInList),
            ("0, ", EofInValue),
            ("0 1", ExpectedComma),
            ("0, ]", TrailingComma),
            ("0,0,0,0,0,0,", TrailingCharacters),
            ("0,0,0,0,0,0, ]", TrailingComma),
            ("0,0,0,0,0,0,1]", TrailingCharacters),
        ] {
            assert_eq!(
                read_sequence(input.as_bytes(), |_, _| Ok::<_, ()>(1)),
                Err(Error::Syntax(code))
            );
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ObjectError<E> {
    Syntax(Syntax),
    Key(E),
    Duplicate(Field),
    Value(Option<Field>, E),
    Missing(Field),
    InvalidKeyWidth,
    InvalidValueWidth(Option<Field>),
}

/// Start after '{'. Decode a complete quoted key (including both quotes
/// in its width). The value reader receives everything immediately after
/// the colon, including whitespace, and must skip one value for None.
/// Return the unread suffix after '}'. Stop at the first visitor error.
pub fn read_map<'a, E>(
    mut input: &'a [u8],
    mut key: impl FnMut(&'a [u8]) -> Result<(std::borrow::Cow<'a, [u8]>, usize), E>,
    mut value: impl FnMut(Option<Field>, &'a [u8]) -> Result<usize, E>,
) -> Result<&'a [u8], ObjectError<E>> {
    use ObjectError::{InvalidKeyWidth, InvalidValueWidth, Syntax as Bad};
    let mut fields = MapFields::default();
    let mut first = true;
    loop {
        input = skip_space(input);
        match input {
            [] => return Err(Bad(Syntax::EofInObject)),
            [b'}', tail @ ..] => {
                fields.finish().map_err(ObjectError::Missing)?;
                return Ok(tail);
            }
            _ if first => first = false,
            [b',', tail @ ..] => {
                input = skip_space(tail);
                match input.first() {
                    None => return Err(Bad(Syntax::EofInValue)),
                    Some(b'}') => return Err(Bad(Syntax::TrailingComma)),
                    _ => {}
                }
            }
            _ => return Err(Bad(Syntax::ExpectedObjectComma)),
        }
        if !input.starts_with(b"\"") {
            return Err(Bad(Syntax::KeyMustBeString));
        }
        let (name, width) = key(input).map_err(ObjectError::Key)?;
        if width < 2 || input.get(width - 1) != Some(&b'"') {
            return Err(InvalidKeyWidth);
        }
        input = &input[width..];
        fields
            .visit(&name, |field| {
                let rest = match skip_space(input) {
                    [b':', tail @ ..] => tail,
                    [] => return Err(Bad(Syntax::EofInObject)),
                    _ => return Err(Bad(Syntax::ExpectedColon)),
                };
                let width = value(field, rest).map_err(|e| ObjectError::Value(field, e))?;
                if width == 0 || width > rest.len() {
                    return Err(InvalidValueWidth(field));
                }
                input = &rest[width..];
                Ok(())
            })
            .map_err(|err| match err {
                MapError::Duplicate(field) => ObjectError::Duplicate(field),
                MapError::Reader(err) => err,
            })?;
    }
}

#[cfg(test)]
mod object_tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn escaped_duplicate_precedes_missing_colon() {
        let mut count = 0;
        let result = read_map(
            br#""id": 1,"\u0069d"}"#,
            |s| {
                let width = if s[1] == b'i' { 4 } else { 9 };
                Ok::<_, ()>((Cow::Owned(b"id".to_vec()), width))
            },
            |field, s| {
                count += 1;
                assert_eq!(field, Some(Field::Id));
                assert!(s.starts_with(b" 1"));
                Ok(2)
            },
        );
        assert_eq!(result, Err(ObjectError::Duplicate(Field::Id)));
        assert_eq!(count, 1);
    }

    #[test]
    fn invalid_adapter_widths_stop() {
        for width in [0, 1, 2, usize::MAX] {
            assert_eq!(
                read_map(
                    br#""x":0}"#,
                    |_| Ok::<_, ()>((Cow::Borrowed(b"x"), width)),
                    |_, _| panic!()
                ),
                Err(ObjectError::InvalidKeyWidth)
            );
        }
        for width in [0, 3, usize::MAX] {
            assert_eq!(
                read_map(
                    br#""x":0}"#,
                    |_| Ok::<_, ()>((Cow::Borrowed(b"x"), 3)),
                    |_, _| Ok(width)
                ),
                Err(ObjectError::InvalidValueWidth(None))
            );
        }
    }
}

/// None disables depth checks. A zero counter at entry is outside the
/// normal reader contract (checked subtraction failure in the target).
pub type Depth = Option<std::num::NonZeroU8>;

#[derive(Debug, Eq, PartialEq)]
pub enum EnvelopeError<E, U = u8> {
    Syntax(Syntax),
    /// Native invalid-type handling is delegated at 0x1f5be96.
    UnexpectedInput(U),
    Sequence(Error<E>),
    Object(ObjectError<E>),
}

/// Read one DelayedAction container. Pass the reduced budget by value so
/// siblings share the same allowance. Values in arrays start at the first
/// non-space byte, while map values start immediately after the colon.
/// The caller decodes quoted keys and consumes or skips one value per call.
pub fn read_envelope<'a, E>(
    input: &'a [u8],
    depth: Depth,
    key: impl FnMut(&'a [u8]) -> Result<(std::borrow::Cow<'a, [u8]>, usize), E>,
    mut value: impl FnMut(Option<Field>, &'a [u8], Depth) -> Result<usize, E>,
) -> Result<&'a [u8], EnvelopeError<E>> {
    use EnvelopeError::{Syntax as Bad, UnexpectedInput};
    let (opener, rest) = skip_space(input)
        .split_first()
        .ok_or(Bad(Syntax::EofInValue))?;
    if !matches!(opener, b'[' | b'{') {
        return Err(UnexpectedInput(*opener));
    }
    let nested = match depth {
        None => None,
        Some(n) => Some(std::num::NonZeroU8::new(n.get() - 1).ok_or(Bad(Syntax::RecursionLimit))?),
    };
    if *opener == b'[' {
        read_sequence(rest, |field, s| value(Some(field), s, nested))
            .map_err(EnvelopeError::Sequence)
    } else {
        read_map(rest, key, |field, s| value(field, s, nested)).map_err(EnvelopeError::Object)
    }
}

#[cfg(test)]
mod envelope_tests {
    use super::*;
    use std::{borrow::Cow, num::NonZeroU8};

    #[test]
    fn siblings_keep_the_same_budget_and_return_suffix() {
        for s in [
            &b" \t[0,0,0,0,0,0]!"[..],
            &br#"{"user":0,"action":0,"id":0,"is_frontend":0,"expires_after":0,"broadcaster":0}!"#
                [..],
        ] {
            let mut seen = Vec::new();
            let tail = read_envelope(
                s,
                NonZeroU8::new(2),
                |s| {
                    let end = 1 + s[1..].iter().position(|b| *b == b'"').unwrap();
                    Ok::<_, ()>((Cow::Borrowed(&s[1..end]), end + 1))
                },
                |field, rest, depth| {
                    assert_eq!(depth, NonZeroU8::new(1));
                    assert_eq!(rest[0], b'0');
                    seen.push(field.unwrap());
                    Ok(1)
                },
            );
            assert_eq!(tail, Ok(&b"!"[..]));
            assert_eq!(seen, ORDER);
        }
    }

    #[test]
    fn nested_limit_reaches_parent_as_child_error() {
        let result = read_envelope(
            b"[[]]",
            NonZeroU8::new(2),
            |_| panic!(),
            |_, s, depth| {
                read_envelope::<()>(s, depth, |_| panic!(), |_, _, _| panic!())
                    .map(|tail| s.len() - tail.len())
            },
        );
        assert_eq!(
            result,
            Err(EnvelopeError::Sequence(Error::Child(
                Field::User,
                EnvelopeError::Syntax(Syntax::RecursionLimit)
            )))
        );
    }
}

/// Complete wrong-type literals or a handoff to a deeper scalar reader.
#[derive(Debug, PartialEq, Eq)]
pub enum Unexpected {
    Bool(bool),
    Null,
    StringReader,
    NumberReader,
}

/// Like read_envelope, with the literal and fallback branches of 0x1d76fd0.
/// A complete literal fails immediately, without checking a following separator.
pub fn read_detailed<'a, E>(
    input: &'a [u8],
    depth: Depth,
    key: impl FnMut(&'a [u8]) -> Result<(std::borrow::Cow<'a, [u8]>, usize), E>,
    value: impl FnMut(Option<Field>, &'a [u8], Depth) -> Result<usize, E>,
) -> Result<&'a [u8], EnvelopeError<E, Unexpected>> {
    use EnvelopeError::{Object, Sequence, Syntax as Bad, UnexpectedInput as Wrong};
    use Unexpected::*;
    read_envelope(input, depth, key, value).map_err(|err| {
        let first = match err {
            Object(e) => return Object(e),
            Sequence(e) => return Sequence(e),
            Bad(e) => return Bad(e),
            Wrong(b) => b,
        };
        let (word, kind): (&[u8], _) = match first {
            b'f' => (b"false", Bool(false)),
            b't' => (b"true", Bool(true)),
            b'n' => (b"null", Null),
            b'"' => return Wrong(StringReader),
            b'-' | b'0'..=b'9' => return Wrong(NumberReader),
            _ => return Bad(Syntax::ExpectedValue),
        };
        let token = skip_space(input);
        if token.starts_with(word) {
            Wrong(kind)
        } else if word.starts_with(token) {
            Bad(Syntax::EofInValue)
        } else {
            Bad(Syntax::ExpectedIdent)
        }
    })
}

#[test]
fn literal_error_precedes_depth_or_suffix() {
    use EnvelopeError::{Syntax as Bad, UnexpectedInput as Wrong};
    let parse = |s: &'static [u8]| {
        read_detailed::<()>(
            s,
            std::num::NonZeroU8::new(1),
            |_| panic!(),
            |_, _, _| panic!(),
        )
    };
    assert_eq!(parse(b" \tfalseX"), Err(Wrong(Unexpected::Bool(false))));
    assert_eq!(parse(b"null]"), Err(Wrong(Unexpected::Null)));
    assert_eq!(parse(b"tru"), Err(Bad(Syntax::EofInValue)));
    assert_eq!(parse(b"trX"), Err(Bad(Syntax::ExpectedIdent)));
    assert_eq!(parse(b"True"), Err(Bad(Syntax::ExpectedValue)));
    assert_eq!(parse(b"["), Err(Bad(Syntax::RecursionLimit)));
}

/// Numeric wrong-type payloads and unresolved continuations at 0x1d76380.
/// FloatBits retains negative zero. Continuation offsets are relative to
/// the token and point at the first byte the next stage must process.
#[derive(Debug, Eq, PartialEq)]
pub enum UnexpectedNumber {
    Unsigned(u64),
    Signed(i64),
    FloatBits(u64),
    Fraction(usize),
    Exponent(usize),
    LongInteger(usize),
}

/// Continue Unexpected::NumberReader on the same input, including whitespace.
/// Like the native wrong-type path this stops before unrelated trailing bytes.
pub fn read_unexpected_number(input: &[u8]) -> Result<UnexpectedNumber, Syntax> {
    number_prefix(input, Stage::Integer)
}

#[derive(Clone, Copy)]
enum Stage {
    Integer,
    Decimal,
    Exponent,
}

fn number_prefix(input: &[u8], stage: Stage) -> Result<UnexpectedNumber, Syntax> {
    use UnexpectedNumber::*;
    let token = skip_space(input);
    let negative = token.starts_with(b"-");
    let start = usize::from(negative);
    let first = *token.get(start).ok_or(Syntax::EofInValue)?;
    if !first.is_ascii_digit() {
        return Err(Syntax::InvalidNumber);
    }
    let mut magnitude = u64::from(first - b'0');
    for (index, &byte) in token.iter().enumerate().skip(start + 1) {
        match byte {
            b'.' if matches!(stage, Stage::Integer) => return Ok(Fraction(index)),
            b'.' => return fraction(token, index, magnitude, 0, stage),
            b'e' | b'E' if matches!(stage, Stage::Exponent) => {
                return exponent(token, index, magnitude, 0)
            }
            b'e' | b'E' => return Ok(Exponent(index)),
            b'0'..=b'9' => {
                if first == b'0' {
                    return Err(Syntax::InvalidNumber);
                }
                let Some(next) = magnitude
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(u64::from(byte - b'0')))
                else {
                    if matches!(stage, Stage::Exponent) {
                        return long_integer(token, index, magnitude);
                    }
                    return Ok(LongInteger(index));
                };
                magnitude = next;
            }
            _ => break,
        }
    }
    Ok(if !negative {
        Unsigned(magnitude)
    } else if (1..=1 << 63).contains(&magnitude) {
        Signed(magnitude.wrapping_neg() as i64)
    } else {
        FloatBits((-(magnitude as f64)).to_bits())
    })
}

#[test]
fn unexpected_number_boundaries() {
    use UnexpectedNumber::*;
    let parse = read_unexpected_number;
    assert_eq!(parse(b"-"), Err(Syntax::EofInValue));
    assert_eq!(parse(b"- 1"), Err(Syntax::InvalidNumber));
    assert_eq!(parse(b"00"), Err(Syntax::InvalidNumber));
    assert_eq!(parse(b" -0]"), Ok(FloatBits(1 << 63)));
    assert_eq!(parse(b"-9223372036854775808"), Ok(Signed(i64::MIN)));
    assert_eq!(
        parse(b"-9223372036854775809"),
        Ok(FloatBits(0xc3e0000000000000))
    );
    assert_eq!(parse(b"18446744073709551615"), Ok(Unsigned(u64::MAX)));
    assert_eq!(parse(b"18446744073709551616"), Ok(LongInteger(19)));
    assert_eq!(parse(b" -20."), Ok(Fraction(3)));
    assert_eq!(parse(b"0E"), Ok(Exponent(1)));
}

/// Resolve fractional payloads after NumberReader, stopping at exponents
/// and long integer continuations. Offsets exclude leading whitespace.
pub fn read_decimal_payload(input: &[u8]) -> Result<UnexpectedNumber, Syntax> {
    number_prefix(input, Stage::Decimal)
}

/// Resolve NumberReader through integer overflow and exponent scaling.
/// Returns the wrong-type payload or syntax error, without formatting it.
pub fn read_number_payload(input: &[u8]) -> Result<UnexpectedNumber, Syntax> {
    number_prefix(input, Stage::Exponent)
}

fn long_integer(token: &[u8], index: usize, magnitude: u64) -> Result<UnexpectedNumber, Syntax> {
    // 0x5c51b90 counts the first digit that would overflow too. Defer
    // range checks until any explicit exponent has adjusted the scale.
    let skipped = token[index..]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let scale = i32::try_from(skipped).expect("integer scale overflow");
    let end = index + skipped;
    match token.get(end) {
        Some(b'.') => fraction(token, end, magnitude, scale, Stage::Exponent),
        Some(b'e' | b'E') => exponent(token, end, magnitude, scale),
        _ => scaled_decimal(magnitude, scale, token[0] == b'-'),
    }
}

fn fraction(
    token: &[u8],
    dot: usize,
    mut magnitude: u64,
    mut scale: i32,
    stage: Stage,
) -> Result<UnexpectedNumber, Syntax> {
    let mut end = dot + 1;
    if !token.get(end).ok_or(Syntax::EofInValue)?.is_ascii_digit() {
        return Err(Syntax::InvalidNumber);
    }
    while let Some(&digit) = token.get(end).filter(|b| b.is_ascii_digit()) {
        let Some(next) = magnitude
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(digit - b'0')))
        else {
            // 0x5c52460 skips the entire tail without rounding or rescaling.
            end += token[end..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            break;
        };
        magnitude = next;
        scale = scale.checked_sub(1).expect("fraction scale overflow");
        end += 1;
    }
    if matches!(token.get(end), Some(b'e' | b'E')) {
        if matches!(stage, Stage::Exponent) {
            return exponent(token, end, magnitude, scale);
        }
        return Ok(UnexpectedNumber::Exponent(end));
    }
    scaled_decimal(magnitude, scale, token[0] == b'-')
}

fn exponent(
    token: &[u8],
    marker: usize,
    magnitude: u64,
    scale: i32,
) -> Result<UnexpectedNumber, Syntax> {
    let mut digits = &token[marker + 1..];
    let subtract = digits.starts_with(b"-");
    if subtract || digits.starts_with(b"+") {
        digits = &digits[1..];
    }
    if !digits.first().ok_or(Syntax::EofInValue)?.is_ascii_digit() {
        return Err(Syntax::InvalidNumber);
    }
    let negative = token[0] == b'-';
    let mut power = 0i32;
    for &digit in digits.iter().take_while(|b| b.is_ascii_digit()) {
        let Some(next) = power
            .checked_mul(10)
            .and_then(|p| p.checked_add(i32::from(digit - b'0')))
        else {
            // 0x5c525c0 distinguishes zero significands even for positive overflow.
            return if subtract || magnitude == 0 {
                scaled_decimal(0, 0, negative)
            } else {
                Err(Syntax::NumberOutOfRange)
            };
        };
        power = next;
    }
    let combined = scale.saturating_add(if subtract { -power } else { power });
    scaled_decimal(magnitude, combined, negative)
}

fn scaled_decimal(
    magnitude: u64,
    mut scale: i32,
    negative: bool,
) -> Result<UnexpectedNumber, Syntax> {
    let mut value = magnitude as f64;
    while scale < -308 && value != 0.0 {
        value /= 1e308;
        scale += 308;
    }
    if value != 0.0 {
        if scale > 308 {
            return Err(Syntax::NumberOutOfRange);
        }
        // Round the power separately, as in the table at 0x945558.
        let factor = format!("1e{}", scale.abs()).parse::<f64>().unwrap();
        if scale < 0 {
            value /= factor;
        } else {
            value *= factor;
            if value.is_infinite() {
                return Err(Syntax::NumberOutOfRange);
            }
        }
    }
    Ok(UnexpectedNumber::FloatBits(
        (if negative { -value } else { value }).to_bits(),
    ))
}

#[test]
fn fractional_digits_and_scale() {
    use UnexpectedNumber::*;
    let parse = read_decimal_payload;
    assert_eq!(parse(b"-0."), Err(Syntax::EofInValue));
    assert_eq!(parse(b"1.e1"), Err(Syntax::InvalidNumber));
    assert_eq!(parse(b" -1.25]"), Ok(FloatBits((-1.25f64).to_bits())));
    assert_eq!(parse(b"18446744073709551615.999E"), Ok(Exponent(24)));
    assert_eq!(parse(b"-0.00"), Ok(FloatBits(1 << 63)));
    assert_eq!(
        parse(format!("0.{}5", "0".repeat(323)).as_bytes()),
        Ok(FloatBits(1))
    );
}

#[test]
fn exponent_errors_and_signed_underflow() {
    use UnexpectedNumber::FloatBits;
    let parse = read_number_payload;
    assert_eq!(parse(b"1E+"), Err(Syntax::EofInValue));
    assert_eq!(parse(b"0.1e-]"), Err(Syntax::InvalidNumber));
    assert_eq!(parse(b" 1.25E+2,"), Ok(FloatBits(125f64.to_bits())));
    assert_eq!(parse(b"1e308"), Ok(FloatBits(1e308f64.to_bits())));
    assert_eq!(parse(b"2e308"), Err(Syntax::NumberOutOfRange));
    assert_eq!(parse(b"1e2147483648"), Err(Syntax::NumberOutOfRange));
    assert_eq!(parse(b"-0e2147483648"), Ok(FloatBits(1 << 63)));
    assert_eq!(parse(b"-1.23e-2147483647"), Ok(FloatBits(1 << 63)));
    assert_eq!(parse(b"-1e-2147483648"), Ok(FloatBits(1 << 63)));
}

#[test]
fn long_integer_suffix_precedes_range_check() {
    use UnexpectedNumber::FloatBits;
    let parse = read_number_payload;
    assert_eq!(
        parse(b"18446744073709551616"),
        Ok(FloatBits(0x43f0000000000000))
    );
    assert_eq!(
        parse(b"-100000000000000000000.9E-20]"),
        Ok(FloatBits((-1.0f64).to_bits()))
    );
    let huge = format!("1{}", "0".repeat(400));
    assert_eq!(parse(huge.as_bytes()), Err(Syntax::NumberOutOfRange));
    assert_eq!(
        parse(format!("{huge}.").as_bytes()),
        Err(Syntax::EofInValue)
    );
    assert_eq!(
        parse(format!("{huge}.e1").as_bytes()),
        Err(Syntax::InvalidNumber)
    );
    assert_eq!(
        parse(format!("{huge}e-400").as_bytes()),
        Ok(FloatBits(1f64.to_bits()))
    );
}

/// String result before wrong-type formatting. The width includes both quotes.
/// Unicode points just past the escape marker, relative to the quoted token.
#[derive(Debug, PartialEq, Eq)]
pub enum StringPrefix<'a> {
    Complete(std::borrow::Cow<'a, [u8]>, usize),
    Unicode(Vec<u8>, usize),
}

/// Continue Unexpected::StringReader. Preserve raw bytes as in the slice reader
/// at 0x5c56b60. Unescaped input needs no scratch copy.
pub fn read_string_prefix(input: &[u8]) -> Result<StringPrefix<'_>, Syntax> {
    string_payload(input, false)
}

fn string_payload(input: &[u8], unicode: bool) -> Result<StringPrefix<'_>, Syntax> {
    use std::borrow::Cow;
    let token = skip_space(input);
    if token.first() != Some(&b'"') {
        return Err(Syntax::ExpectedValue);
    }
    let mut start = 1;
    let mut scratch = Vec::new();
    loop {
        let span = &token[start..];
        let n = span
            .iter()
            .position(|&b| b < 32 || matches!(b, b'"' | b'\\'))
            .ok_or(Syntax::EofInString)?;
        let end = start + n;
        match token[end] {
            b'"' => {
                let bytes = if scratch.is_empty() {
                    Cow::Borrowed(&span[..n])
                } else {
                    scratch.extend_from_slice(&span[..n]);
                    Cow::Owned(scratch)
                };
                return Ok(StringPrefix::Complete(bytes, end + 1));
            }
            b'\\' => {
                scratch.extend_from_slice(&span[..n]);
                start = end + 2;
                scratch.push(match *token.get(end + 1).ok_or(Syntax::EofInString)? {
                    b @ (b'"' | b'\\' | b'/') => b,
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => 10,
                    b'r' => 13,
                    b't' => 9,
                    b'u' if unicode => {
                        let scalar = unicode_escape(token, &mut start)?;
                        scratch.extend_from_slice(scalar.encode_utf8(&mut [0; 4]).as_bytes());
                        continue;
                    }
                    b'u' => return Ok(StringPrefix::Unicode(scratch, start)),
                    _ => return Err(Syntax::InvalidEscape),
                });
            }
            _ => return Err(Syntax::ControlInString),
        }
    }
}

#[test]
fn wrong_string_escape_precedence() {
    use std::borrow::Cow;
    use StringPrefix::*;
    assert!(matches!(
        read_string_prefix(b" \"ab\"!"),
        Ok(Complete(Cow::Borrowed(b"ab"), 4))
    ));
    assert_eq!(
        read_string_prefix(b"\"a\\tb\"x"),
        Ok(Complete(Cow::Owned(b"a\tb".to_vec()), 6))
    );
    assert_eq!(read_string_prefix(b"\"\\n\\u"), Ok(Unicode(vec![10], 5)));
    assert_eq!(read_string_prefix(b"\"a\\"), Err(Syntax::EofInString));
    assert_eq!(read_string_prefix(b"\"\\\n"), Err(Syntax::InvalidEscape));
    assert_eq!(read_string_prefix(b"\"\n\\"), Err(Syntax::ControlInString));
}

/// Resolve StringReader through the closing quote, including strict Unicode
/// escapes. Returns decoded bytes and width from the opening quote.
pub fn read_string_payload(input: &[u8]) -> Result<(std::borrow::Cow<'_, [u8]>, usize), Syntax> {
    match string_payload(input, true)? {
        StringPrefix::Complete(bytes, width) => Ok((bytes, width)),
        StringPrefix::Unicode(..) => unreachable!("Unicode decoding enabled"),
    }
}

fn hex_unit(token: &[u8], cursor: &mut usize) -> Result<u16, Syntax> {
    // The four-byte availability test precedes even a bad first digit.
    let digits = token.get(*cursor..*cursor + 4).ok_or(Syntax::EofInString)?;
    *cursor += 4;
    digits.iter().try_fold(0u16, |acc, &b| {
        let digit = char::from(b).to_digit(16).ok_or(Syntax::InvalidEscape)?;
        Ok((acc << 4) | digit as u16)
    })
}

fn unicode_escape(token: &[u8], cursor: &mut usize) -> Result<char, Syntax> {
    let first = hex_unit(token, cursor)?;
    if !(0xd800..=0xdbff).contains(&first) {
        return char::from_u32(first.into()).ok_or(Syntax::UnpairedSurrogate);
    }
    for expected in br"\u" {
        if token.get(*cursor).ok_or(Syntax::EofInString)? != expected {
            return Err(Syntax::ExpectedSurrogateEscape);
        }
        *cursor += 1;
    }
    let second = hex_unit(token, cursor)?;
    char::decode_utf16([first, second])
        .next()
        .unwrap()
        .map_err(|_| Syntax::UnpairedSurrogate)
}

#[test]
fn string_surrogate_and_truncation_order() {
    use Syntax::*;
    let (bytes, n) = read_string_payload(br#""\uD83D\uDE80\n"!"#).unwrap();
    assert_eq!(bytes.as_ref(), "🚀\n".as_bytes());
    assert_eq!(n, 16);
    for (s, err) in [
        (r#""\uX00"#, EofInString),
        (r#""\uX000"#, InvalidEscape),
        (r#""\udfff"#, UnpairedSurrogate),
        (r#""\ud800\"#, EofInString),
        (r#""\ud800\n"#, ExpectedSurrogateEscape),
        (r#""\ud800\u0000"#, UnpairedSurrogate),
    ] {
        assert_eq!(read_string_payload(s.as_bytes()), Err(err));
    }
}

/// Decode DelayedAction keys with the slice reader shared by the wrong-type
/// string branch. Dispatch on decoded bytes, advance by the encoded width.
/// The caller still reads child values and skips unknown values (None).
pub fn read_delayed<'a, E: From<Syntax>>(
    input: &'a [u8],
    depth: Depth,
    value: impl FnMut(Option<Field>, &'a [u8], Depth) -> Result<usize, E>,
) -> Result<&'a [u8], EnvelopeError<E, Unexpected>> {
    read_detailed(
        input,
        depth,
        |s| read_string_payload(s).map_err(E::from),
        value,
    )
}

#[test]
fn decoded_key_error_order() {
    let parse = |s| {
        read_delayed(s, None, |field, _, _| {
            assert_eq!(field, Some(Field::Id));
            Ok::<_, Syntax>(1)
        })
    };
    assert_eq!(
        parse(br#"{"\u0069d":0,"i\u0064"}"#),
        Err(EnvelopeError::Object(ObjectError::Duplicate(Field::Id)))
    );
    assert_eq!(
        parse(br#"{"id":0,"id\uDC00"}"#),
        Err(EnvelopeError::Object(ObjectError::Key(
            Syntax::UnpairedSurrogate
        )))
    );
}

#[test]
fn decoded_width_and_unknown_keys() {
    let mut fields = Vec::new();
    let rest = read_delayed(
        br#"{"\uD800\uDC00":0,"i\u0064":0,"user":0,"action":0,"is_frontend":0,"broadcaster":0}tail"#,
        None,
        |field, bytes, _| {
            fields.push(field);
            assert_eq!(bytes[0], b'0');
            Ok::<_, Syntax>(1)
        },
    );
    assert_eq!(rest, Ok(&b"tail"[..]));
    assert_eq!(
        fields,
        [
            None,
            Some(Field::Id),
            Some(Field::User),
            Some(Field::Action),
            Some(Field::IsFrontend),
            Some(Field::Broadcaster)
        ]
    );
}

/// Numeric branch of the ignored-value reader at 0x1d75819. Return None
/// for other token kinds. Width includes leading whitespace, leaving the
/// delimiter to the enclosing object or list. No numeric conversion occurs.
pub fn skip_ignored_number(input: &[u8]) -> Option<Result<usize, Syntax>> {
    let token = skip_space(input);
    let mut i = match token.first()? {
        b'-' => 1,
        b'0'..=b'9' => 0,
        _ => return None,
    };
    let digit = |i: usize| token.get(i).is_some_and(u8::is_ascii_digit);
    let invalid = Some(Err(Syntax::InvalidNumber));
    if token.get(i) == Some(&b'0') {
        i += 1;
        if digit(i) {
            return invalid;
        }
    } else if digit(i) {
        while digit(i) {
            i += 1;
        }
    } else {
        return invalid;
    }
    if token.get(i) == Some(&b'.') {
        i += 1;
        if !digit(i) {
            return invalid;
        }
        while digit(i) {
            i += 1;
        }
    }
    if matches!(token.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(token.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !digit(i) {
            return invalid;
        }
        while digit(i) {
            i += 1;
        }
    }
    Some(Ok(input.len() - token.len() + i))
}

#[test]
fn ignored_number_boundaries() {
    for s in ["-", "-01", "1.", "1.e3", "1e", "0.0E+", "1e-!"] {
        assert_eq!(
            skip_ignored_number(s.as_bytes()),
            Some(Err(Syntax::InvalidNumber))
        );
    }
    assert_eq!(skip_ignored_number(b" +1"), None);
    assert_eq!(skip_ignored_number(b" \t-0.4E+51]"), Some(Ok(10)));
    assert_eq!(
        read_number_payload(b"1e9999"),
        Err(Syntax::NumberOutOfRange)
    );
    assert_eq!(skip_ignored_number(b"1e9999,"), Some(Ok(6)));
}

#[test]
fn ignored_number_returns_to_key_dispatch() {
    let result = read_delayed(
        br#"{"id":0,"x": -1.25e9999,"i\u0064"}"#,
        None,
        |field, s, _| match field {
            Some(Field::Id) => Ok(1),
            None => skip_ignored_number(s).unwrap(),
            _ => unreachable!(),
        },
    );
    assert_eq!(
        result,
        Err(EnvelopeError::Object(ObjectError::Duplicate(Field::Id)))
    );
}

/// Unknown string value at 0x1d75802. Include leading whitespace in the
/// consumed width. The skip path checks hex units without combining them.
pub fn skip_ignored_string(input: &[u8]) -> Option<Result<usize, Syntax>> {
    let token = skip_space(input);
    if token.first() != Some(&b'"') {
        return None;
    }
    let mut cursor = 1;
    while let Some(&byte) = token.get(cursor) {
        cursor += 1;
        match byte {
            b'"' => return Some(Ok(input.len() - token.len() + cursor)),
            0..=31 => return Some(Err(Syntax::ControlInString)),
            b'\\' => match token.get(cursor) {
                Some(b'u') => {
                    cursor += 1;
                    if let Err(error) = hex_unit(token, &mut cursor) {
                        return Some(Err(error));
                    }
                }
                Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => cursor += 1,
                Some(_) => return Some(Err(Syntax::InvalidEscape)),
                None => break,
            },
            _ => {}
        }
    }
    Some(Err(Syntax::EofInString))
}

#[test]
fn skipped_strings_validate_units_independently() {
    for s in [br#""\ud800""#, br#""\udfff""#] {
        assert!(read_string_payload(s).is_err());
        assert_eq!(skip_ignored_string(s), Some(Ok(8)));
    }
    assert_eq!(
        skip_ignored_string(br#""\ug""#),
        Some(Err(Syntax::EofInString))
    );
    assert_eq!(
        skip_ignored_string(br#""\ud800\ug000""#),
        Some(Err(Syntax::InvalidEscape))
    );
}

#[test]
fn skipped_string_resumes_at_map_separator() {
    let result = read_delayed(
        br#"{"id":0,"extra": "\ud800\",","id"}"#,
        None,
        |field, s, _| match field {
            Some(Field::Id) => Ok(1),
            None => skip_ignored_string(s).unwrap(),
            _ => unreachable!(),
        },
    );
    assert_eq!(
        result,
        Err(EnvelopeError::Object(ObjectError::Duplicate(Field::Id)))
    );
}

/// Scalar paths of the ignored-value reader at 0x1d75560. Return None
/// only for an array or object, which needs the separate container stack.
/// A successful width includes leading whitespace but excludes separators.
pub fn skip_ignored_scalar(input: &[u8]) -> Option<Result<usize, Syntax>> {
    let token = skip_space(input);
    let word: &[u8] = match token.first() {
        Some(b'[' | b'{') => return None,
        Some(b'"') => return skip_ignored_string(input),
        Some(b'-' | b'0'..=b'9') => return skip_ignored_number(input),
        Some(b'n') => b"null",
        Some(b't') => b"true",
        Some(b'f') => b"false",
        None => return Some(Err(Syntax::EofInValue)),
        _ => return Some(Err(Syntax::ExpectedValue)),
    };
    Some(if token.starts_with(word) {
        Ok(input.len() - token.len() + word.len())
    } else if word.starts_with(token) {
        Err(Syntax::EofInValue)
    } else {
        Err(Syntax::ExpectedIdent)
    })
}

#[test]
fn ignored_scalar_boundaries() {
    assert_eq!(skip_ignored_scalar(b" trueX"), Some(Ok(5)));
    assert_eq!(skip_ignored_scalar(b" \n"), Some(Err(Syntax::EofInValue)));
    assert_eq!(skip_ignored_scalar(b"fals"), Some(Err(Syntax::EofInValue)));
    assert_eq!(
        skip_ignored_scalar(b"nu,"),
        Some(Err(Syntax::ExpectedIdent))
    );
    assert_eq!(
        skip_ignored_scalar(b"NaN"),
        Some(Err(Syntax::ExpectedValue))
    );
    assert_eq!(skip_ignored_scalar(b" ["), None);
    assert_eq!(skip_ignored_scalar(b"{"), None);
}

#[test]
fn repeated_unknown_scalars_resume_at_known_key() {
    let result = read_delayed(
        br#"{"id":1,"x":null,"x": false,"x":"\udc00","x":1e999,"x":true,"id"}"#,
        None,
        |field, s, _| match field {
            Some(Field::Id) => Ok(1),
            None => skip_ignored_scalar(s).unwrap(),
            _ => unreachable!(),
        },
    );
    assert_eq!(
        result,
        Err(EnvelopeError::Object(ObjectError::Duplicate(Field::Id)))
    );
}

/// Consume one unknown field value, including leading whitespace. Ignored
/// containers use their own delimiter stack, independent of envelope depth.
pub fn skip_ignored_value(input: &[u8]) -> Result<usize, Syntax> {
    let mut parents = Vec::new();
    let mut rest = input;
    loop {
        rest = skip_space(rest);
        let mut after_value = match skip_ignored_scalar(rest) {
            Some(width) => {
                rest = &rest[width?..];
                true
            }
            None => {
                parents.push(rest[0]);
                rest = &rest[1..];
                false
            }
        };
        while let Some(&opener) = parents.last() {
            rest = skip_space(rest);
            let object = opener == b'{';
            match (opener, rest.first()) {
                (b'[', Some(b']')) | (b'{', Some(b'}')) => {
                    parents.pop();
                    rest = &rest[1..];
                    after_value = true;
                    continue;
                }
                (_, None) if object => return Err(Syntax::EofInObject),
                (_, None) => return Err(Syntax::EofInList),
                (_, Some(b',')) if after_value => rest = skip_space(&rest[1..]),
                _ if after_value && object => return Err(Syntax::ExpectedObjectComma),
                _ if after_value => return Err(Syntax::ExpectedComma),
                _ => {}
            }
            if object {
                if rest.is_empty() {
                    return Err(Syntax::EofInObject);
                }
                let width = skip_ignored_string(rest).ok_or(Syntax::KeyMustBeString)??;
                rest = match skip_space(&rest[width..]) {
                    [b':', tail @ ..] => tail,
                    [] => return Err(Syntax::EofInObject),
                    _ => return Err(Syntax::ExpectedColon),
                };
            }
            break;
        }
        if parents.is_empty() {
            return Ok(input.len() - rest.len());
        }
    }
}

#[test]
fn ignored_container_error_order() {
    use Syntax::*;
    for (s, error) in [
        ("[ ", EofInList),
        ("[1,", EofInValue),
        ("[1,]", ExpectedValue),
        ("[{}", EofInList),
        ("[{} }", ExpectedComma),
        ("{\"x\":[], ", EofInObject),
        ("{\"x\":[],}", KeyMustBeString),
        ("{\"x\":[]]", ExpectedObjectComma),
        ("{\"x\" 0}", ExpectedColon),
        ("{\"x\":", EofInValue),
        (r#"{"\uD800": [false,truX]}"#, ExpectedIdent),
    ] {
        assert_eq!(skip_ignored_value(s.as_bytes()), Err(error), "{s}");
    }
}

#[test]
fn ignored_containers_restore_parent_and_stop_at_suffix() {
    let value = format!(
        "{}{}{} ,",
        "[{\"x\":".repeat(4096),
        "null",
        "}]".repeat(4096)
    );
    assert_eq!(skip_ignored_value(value.as_bytes()), Ok(value.len() - 2));
    let mixed = br#" [{"\ud800":true,"x":{}}, [], -1.2e5]extra"#;
    assert_eq!(skip_ignored_value(mixed), Ok(mixed.len() - 5));
}
