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

pub fn parse(text: &str) -> Result<Data, ParseError> {
    let mut c = Cursor::new(text);
    let result = value(&mut c, 128)?;
    c.finish(result)
}

fn value(c: &mut Cursor<'_>, remaining: u8) -> Result<Data, ParseError> {
    let object = match c.peek() {
        Some(b'{') => true,
        Some(b'[') => false,
        _ => return strings::scalar(c),
    };
    if remaining == 1 {
        return Err(c.at_next(24));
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
fn fields(c: &mut Cursor<'_>, remaining: u8) -> Result<Data, ParseError> {
    let mut entries: Vec<(String, Data)> = Vec::new();
    while has_key(c, entries.is_empty())? {
        let key = strings::quoted(c)?;
        match c.peek() {
            Some(b':') => c.pos += 1,
            None => return Err(c.at_next(3)),
            _ => return Err(c.at_next(6)),
        }
        if entries.is_empty() && key == "$serde_json::private::RawValue" {
            match c.peek() {
                Some(b'"') => (),
                None => return Err(c.at_next(5)),
                _ => return Err(ParseError::Unsupported(c.pos)),
            }
            let inner = strings::quoted(c)?;
            // 0x16b4ada starts a fresh parser. Inner syntax errors are
            // converted at 0x1742270, outside this projection.
            let parsed = parse(&inner).map_err(|_| ParseError::Unsupported(c.pos))?;
            match c.peek() {
                Some(b'}') => c.pos += 1,
                Some(b',') => return Err(c.at_next(21)),
                None => return Err(c.at_next(3)),
                _ => return Err(c.at_next(22)),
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
