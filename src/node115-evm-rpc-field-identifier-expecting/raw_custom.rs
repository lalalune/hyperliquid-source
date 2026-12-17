//! Re-enter a formatted #115 RawValue syntax error as a custom error.
#![forbid(unsafe_code)]
#[path = "raw_syntax.rs"]
pub mod syntax;
use syntax::{
    objects::{
        parse_detailed,
        raw::visitor::{
            self,
            data::{body, Data, Error, Extra},
            MapError,
        },
        Diagnostic, Fault,
    },
    Message,
};

/// Preserve all bytes unless both coordinates parse and exhaust the input.
#[inline(always)]
pub fn recover(input: &str) -> Message<'_> {
    #[inline(always)]
    fn number(s: &str) -> Option<usize> {
        if !s.as_bytes().first()?.is_ascii_digit() {
            return None;
        }
        s.parse().ok()
    }
    #[inline(always)]
    fn split(input: &str) -> Option<Message<'_>> {
        let (text, tail) = input.rsplit_once(" at line ")?;
        let (line, column) = tail.split_once(" column ")?;
        Some(Message {
            text,
            line: number(line)?,
            column: number(column)?,
        })
    }
    split(input).unwrap_or(Message {
        text: input,
        line: 0,
        column: 0,
    })
}

#[derive(Debug, PartialEq)]
#[repr(C)]
pub struct Custom {
    pub(crate) tag: usize,
    pub text: Box<str>,
    pub line: usize,
    pub column: usize,
}

impl Custom {
    #[inline(never)]
    pub fn from_rendered(mut rendered: String) -> Box<Self> {
        let Message { text, line, column } = recover(&rendered);
        rendered.truncate(text.len());
        Box::new(Self {
            tag: 0,
            text: rendered.into_boxed_str(),
            line,
            column,
        })
    }
}

#[derive(Debug, PartialEq)]
pub enum Rejection {
    Syntax(Box<Custom>),
    Other(Diagnostic),
}

fn parse(text: &str) -> Result<Data, Rejection> {
    parse_detailed(text).map_err(|error| {
        let Some(message) = error.syntax_message() else {
            return Rejection::Other(error);
        };
        let mut current = Box::new(Custom {
            tag: 0,
            text: message.text.into(),
            line: message.line,
            column: message.column,
        });
        // Each decoded marker crosses a custom error conversion. The leaf
        // syntax parser always supplies a nonzero line, even at byte zero.
        let mut cause = &error.fault;
        while let Fault::Inner(nested, _) = cause {
            let displayed = Message {
                text: &current.text,
                line: current.line,
                column: current.column,
            }
            .to_string();
            current = Custom::from_rendered(displayed);
            cause = &nested.fault;
        }
        Rejection::Syntax(current)
    })
}

pub fn decode<'a>(
    input: body::Input<'a, Extra<'a>>,
) -> Result<body::Body<Data>, body::Failure<'a, Error<MapError<Rejection>>>> {
    visitor::decode(input, parse)
}
