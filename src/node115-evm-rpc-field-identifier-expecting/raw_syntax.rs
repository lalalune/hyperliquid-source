//! Display path for errors in the buffered #115 RPC RawValue visitor.
#![forbid(unsafe_code)]
#[path = "raw_object.rs"]
pub mod objects;
use objects::{raw::ParseError, Diagnostic, Fault};
use std::fmt;

/// Tags 0 and 1 carry dynamic payloads and have no fixed spelling.
#[inline(never)]
pub fn syntax_text(tag: u8) -> Option<&'static str> {
    Some(match tag {
        2 => "EOF while parsing a list",
        3 => "EOF while parsing an object",
        4 => "EOF while parsing a string",
        5 => "EOF while parsing a value",
        6 => "expected `:`",
        7 => "expected `,` or `]`",
        8 => "expected `,` or `}`",
        9 => "expected ident",
        10 => "expected value",
        11 => "expected `\"`",
        12 => "invalid escape",
        13 => "invalid number",
        14 => "number out of range",
        15 => "invalid unicode code point",
        16 => r"control character (\u0000-\u001F) found while parsing a string",
        17 => "key must be a string",
        18 => "invalid value: expected key to be a number in quotes",
        19 => "float key must be finite (got NaN or +/-inf)",
        20 => "lone leading surrogate in hex escape",
        21 => "trailing comma",
        22 => "trailing characters",
        23 => "unexpected end of hex escape",
        24 => "recursion limit exceeded",
        _ => return None,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub text: &'a str,
    pub line: usize,
    pub column: usize,
}

impl fmt::Display for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text)?;
        if self.line != 0 {
            write!(f, " at line {} column {}", self.line, self.column)?;
        }
        Ok(())
    }
}

impl Diagnostic {
    /// Use the decoded error's own position once, regardless of nesting.
    pub fn syntax_message(&self) -> Option<Message<'static>> {
        let mut d = self;
        while let Fault::Inner(inner, _) = &d.fault {
            d = inner;
        }
        let Fault::Parse(ParseError::Syntax(tag, _)) = d.fault else {
            return None;
        };
        Some(Message {
            text: syntax_text(tag)?,
            line: d.line,
            column: d.column,
        })
    }
}
