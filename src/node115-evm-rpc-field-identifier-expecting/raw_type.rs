//! Preserve leaf syntax until a decoded marker converts it to a custom error.
#![forbid(unsafe_code)]
#[path = "raw_custom.rs"]
pub mod custom;
#[path = "raw_position.rs"]
pub mod position;
use custom::{
    syntax::{
        objects::{
            expected::RawVisitor,
            raw::visitor::{
                data::{body, Data, Error, Extra},
                MapError,
            },
            Diagnostic, Fault, Unexpected,
        },
        Message,
    },
    Custom,
};
use serde_core::de::Unexpected as TokenKind;
use std::fmt;
use unexpected3922::Token;

impl fmt::Display for RawVisitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.expecting(&mut (f as &mut dyn fmt::Write))
    }
}

#[inline(never)]
fn owned(args: fmt::Arguments<'_>) -> Box<Custom> {
    Custom::from_rendered(args.to_string())
}

#[inline(never)]
pub fn invalid_type(kind: TokenKind<'_>, expected: &dyn fmt::Display) -> Box<Custom> {
    owned(format_args!(
        "invalid type: {}, expected {}",
        Token(kind),
        expected
    ))
}

fn token(value: &Unexpected) -> TokenKind<'static> {
    match *value {
        Unexpected::Bool(b) => TokenKind::Bool(b),
        Unexpected::Signed(i) => TokenKind::Signed(i),
        Unexpected::Unsigned(u) => TokenKind::Unsigned(u),
        Unexpected::Float(x) => TokenKind::Float(x),
        Unexpected::Null => TokenKind::Unit,
        Unexpected::Map => TokenKind::Map,
        Unexpected::Sequence => TokenKind::Seq,
    }
}

#[derive(Debug, PartialEq)]
pub enum Rendered {
    Syntax(Message<'static>),
    Data(Box<Custom>),
    Other(Diagnostic),
}

pub(crate) fn convert(diagnostic: Diagnostic) -> Rendered {
    let mut leaf = &diagnostic;
    while let Fault::Inner(next, _) = &leaf.fault {
        leaf = next;
    }
    let mut cause = &diagnostic.fault;
    let mut record = if let Fault::ExpectedRaw(value, _) = &leaf.fault {
        let record = invalid_type(token(value), &RawVisitor);
        // Both the unexpected-token path and the marker reader repair the error.
        let located = position::repair(record, leaf);
        position::repair(located, leaf)
    } else if let Some(message) = leaf.syntax_message() {
        let Fault::Inner(inner, _) = cause else {
            return Rendered::Syntax(message);
        };
        cause = &inner.fault;
        owned(format_args!("{message}"))
    } else {
        return Rendered::Other(diagnostic);
    };
    while let Fault::Inner(inner, _) = cause {
        let message = Message {
            text: &record.text,
            line: record.line,
            column: record.column,
        };
        record = owned(format_args!("{message}"));
        cause = &inner.fault;
    }
    Rendered::Data(record)
}

pub fn decode<'a>(
    input: body::Input<'a, Extra<'a>>,
) -> Result<body::Body<Data>, body::Failure<'a, Error<MapError<Rendered>>>> {
    use custom::syntax::objects::{parse_detailed, raw::visitor};
    visitor::decode(input, |text| parse_detailed(text).map_err(convert))
}
