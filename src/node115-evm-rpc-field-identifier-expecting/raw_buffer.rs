//! Outer RawValue conversion for buffered RPC errors on #115.
#![forbid(unsafe_code)]
#[path = "raw_type.rs"]
pub mod reader;
use reader::custom::syntax::objects::raw::visitor::MapError;
use reader::{
    convert,
    custom::{
        syntax::{
            objects::raw::visitor::data::{body, Data, Error, Extra},
            Message,
        },
        Custom,
    },
    Rendered,
};

/// The buffered map visitor crosses one more custom-error boundary than
/// the inner JSON reader. Even an ordinary syntax fault becomes data here.
#[inline(never)]
fn buffered_error(error: Rendered) -> Rendered {
    let message = match &error {
        Rendered::Syntax(message) => Message {
            text: message.text,
            line: message.line,
            column: message.column,
        },
        Rendered::Data(record) => Message {
            text: &record.text,
            line: record.line,
            column: record.column,
        },
        Rendered::Other(_) => return error,
    };
    Rendered::Data(Custom::from_rendered(message.to_string()))
}

/// Include the conversion at #115 0x16b521a before checking leftover pairs.
pub fn decode_buffered<'a>(
    input: body::Input<'a, Extra<'a>>,
) -> Result<body::Body<Data>, body::Failure<'a, Error<MapError<Rendered>>>> {
    use reader::custom::syntax::objects::{parse_detailed, raw::visitor};
    visitor::decode(input, |text| {
        parse_detailed(text).map_err(|e| buffered_error(convert(e)))
    })
}
