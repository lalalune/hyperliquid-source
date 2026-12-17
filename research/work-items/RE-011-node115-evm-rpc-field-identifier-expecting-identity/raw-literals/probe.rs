#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/raw_json.rs"]
pub mod raw;
use raw::{
    parse,
    visitor::{
        data::{
            body::{message::Message::Str, Failure, Input, Value::*},
            *,
        },
        decode, MapError,
    },
    ParseError::*,
};
use std::io::{self, Read, Write};
fn main() {
    let mut bytes = vec![];
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut input = &bytes[..];
    let mut out = vec![];
    while !input.is_empty() {
        let n = u16::from_le_bytes(input[..2].try_into().unwrap()) as usize;
        let text = std::str::from_utf8(&input[2..2 + n]).unwrap();
        input = &input[2 + n..];
        let pairs = [(Text(Str("$serde_json::private::RawValue")), Text(Str(text)))];
        let mut code = [0; 16];
        code[0] = 1;
        let slots = [Integer(code), Text(Str("m")), Opaque(Extra::Map(&pairs))];
        match decode(Input::Sequence(&slots), parse) {
            Ok(body) => out.push(match body.data.unwrap() {
                Data::Null => 101,
                Data::Bool(false) => 102,
                Data::Bool(true) => 103,
                _ => panic!(),
            }),
            Err(Failure::Data(Error::Map(MapError::Raw(e)))) => {
                let (tag, pos) = match e {
                    Syntax(t, p) => (t, p),
                    Unsupported(p) => (255, p),
                };
                out.push(tag);
                out.extend((pos as u16).to_le_bytes());
            }
            _ => panic!(),
        }
    }
    io::stdout().write_all(&out).unwrap();
}
