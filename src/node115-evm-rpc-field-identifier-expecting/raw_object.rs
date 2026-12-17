//! Raw JSON containers in buffered RPC error data on #115.
#![forbid(unsafe_code)]
#[path = "raw_string.rs"]
pub mod strings;
use raw::{
    visitor::{
        data::{body, Data, Error, Extra},
        MapError,
    },
    Cursor, ParseError,
};
pub use strings::raw;

#[path = "raw_expected.rs"]
pub mod expected;

/// Payload passed to the invalid-type formatter. Container openers are
/// classified without reading the first entry.
#[derive(Debug, PartialEq)]
pub enum Unexpected {
    Bool(bool),
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Null,
    Sequence,
    Map,
}

#[derive(Debug, PartialEq)]
pub enum Fault {
    Parse(ParseError),
    ExpectedRaw(Unexpected, usize),
    /// Keep the position in the decoded string and the outer resume offset.
    Inner(Box<Diagnostic>, usize),
}

impl From<ParseError> for Fault {
    fn from(error: ParseError) -> Self {
        Self::Parse(error)
    }
}

#[derive(Debug, PartialEq)]
pub struct Diagnostic {
    pub fault: Fault,
    pub line: usize,
    pub column: usize,
}

impl Diagnostic {
    fn locate(text: &str, fault: Fault) -> Self {
        let (line, column) = match &fault {
            Fault::Inner(e, _) => (e.line, e.column),
            Fault::Parse(ParseError::Syntax(_, p) | ParseError::Unsupported(p))
            | Fault::ExpectedRaw(_, p) => {
                // A lookahead error can split a UTF-8 code point.
                let prefix = &text.as_bytes()[..*p];
                let line = 1 + prefix.iter().filter(|&&x| x == b'\n').count();
                let column = prefix.rsplit(|&x| x == b'\n').next().unwrap().len();
                (line, column)
            }
        };
        Self {
            fault,
            line,
            column,
        }
    }
}

/// Keep the original prefix-only interface for the earlier parser probes.
pub fn parse(text: &str) -> Result<Data, ParseError> {
    parse_detailed(text).map_err(|e| match e.fault {
        Fault::Parse(e) => e,
        Fault::ExpectedRaw(_, p) | Fault::Inner(_, p) => ParseError::Unsupported(p),
    })
}

pub fn parse_detailed(text: &str) -> Result<Data, Diagnostic> {
    let mut c = Cursor::new(text);
    value(&mut c, 128)
        .and_then(|v| c.finish(v).map_err(Fault::from))
        .map_err(|e| Diagnostic::locate(text, e))
}

pub fn decode_detailed<'a>(
    input: body::Input<'a, Extra<'a>>,
) -> Result<body::Body<Data>, body::Failure<'a, Error<MapError<Diagnostic>>>> {
    raw::visitor::decode(input, parse_detailed)
}

// 0x17077c0 handles strings and EOF before 0x17006b0 sees the token.
#[inline(never)]
fn marker(c: &mut Cursor<'_>) -> Result<String, Fault> {
    let unexpected = match c.peek() {
        Some(b'"') => return strings::quoted(c).map_err(Fault::from),
        Some(b'[') => Unexpected::Sequence,
        Some(b'{') => Unexpected::Map,
        _ => match strings::numbers::scalar(c)? {
            Data::Null => Unexpected::Null,
            Data::Bool(x) => Unexpected::Bool(x),
            Data::Float(x) => Unexpected::Float(x),
            Data::Positive(x) => Unexpected::Unsigned(x),
            Data::Negative(x) => Unexpected::Signed(x),
            _ => unreachable!("non-string scalar"),
        },
    };
    Err(Fault::ExpectedRaw(unexpected, c.pos))
}

fn value(c: &mut Cursor<'_>, remaining: u8) -> Result<Data, Fault> {
    let object = match c.peek() {
        Some(b'{') => true,
        Some(b'[') => false,
        _ => return Ok(strings::scalar(c)?),
    };
    if remaining == 1 {
        return Err(c.at_next(24).into());
    }
    c.pos += 1;
    if object {
        return fields(c, remaining - 1);
    }
    let mut first = true;
    let mut items = Vec::new();
    while strings::numbers::arrays::next(c, &mut first)? {
        items.push(value(c, remaining - 1)?);
    }
    c.pos += 1;
    Ok(Data::Array(items))
}

// 0x17053a0 distinguishes EOF before a separator and EOF after a comma.
#[inline(never)]
fn has_key(c: &mut Cursor<'_>, first: bool) -> Result<bool, ParseError> {
    match c.peek() {
        None => return Err(c.at_next(3)),
        Some(b'}') => return Ok(false),
        Some(_) if first => (),
        Some(b',') => c.pos += 1,
        _ => return Err(c.at_next(8)),
    }
    match c.peek() {
        Some(b'"') => Ok(true),
        Some(b'}') => Err(c.at_next(21)),
        None => Err(c.at_next(5)),
        _ => Err(c.at_next(17)),
    }
}

#[inline(never)]
fn fields(c: &mut Cursor<'_>, remaining: u8) -> Result<Data, Fault> {
    let mut entries: Vec<(String, Data)> = Vec::new();
    while has_key(c, entries.is_empty())? {
        let key = strings::quoted(c)?;
        match c.peek() {
            Some(b':') => c.pos += 1,
            None => return Err(c.at_next(3).into()),
            _ => return Err(c.at_next(6).into()),
        }
        if entries.is_empty() && key == "$serde_json::private::RawValue" {
            let inner = marker(c)?;
            let parsed = parse_detailed(&inner).map_err(|e| Fault::Inner(Box::new(e), c.pos))?;
            match c.peek() {
                Some(b'}') => c.pos += 1,
                Some(b',') => return Err(c.at_next(21).into()),
                None => return Err(c.at_next(3).into()),
                _ => return Err(c.at_next(22).into()),
            }
            return Ok(parsed);
        }
        let item = value(c, remaining)?;
        if let Some((_, old)) = entries.iter_mut().find(|(k, _)| *k == key) {
            *old = item;
        } else {
            entries.push((key, item));
        }
    }
    c.pos += 1;
    Ok(Data::Object(entries))
}

/// Buffered JsonRpcError with the RawValue branch connected to this parser.
pub fn decode<'a>(
    input: body::Input<'a, Extra<'a>>,
) -> Result<body::Body<Data>, body::Failure<'a, Error<MapError<ParseError>>>> {
    raw::visitor::decode(input, parse)
}
