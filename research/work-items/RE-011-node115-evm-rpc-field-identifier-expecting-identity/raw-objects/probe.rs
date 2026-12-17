#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/raw_object.rs"]
pub mod arrays;
use arrays::{decode, raw};
use raw::{
    visitor::{
        data::{
            body::{message::Message::Str, Failure, Input, Value::*},
            *,
        },
        MapError,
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
        match decode(Input::Sequence(&slots)) {
            Ok(body) => emit(body.data.unwrap(), &mut out),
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
fn emit(d: Data, out: &mut Vec<u8>) {
    match d {
        Data::String(s) => {
            out.push(83);
            out.extend((s.len() as u16).to_le_bytes());
            out.extend(s.as_bytes());
        }
        Data::Positive(n) => {
            out.push(1);
            out.extend(n.to_le_bytes());
        }
        Data::Negative(n) => {
            out.push(2);
            out.extend(n.to_le_bytes());
        }
        Data::Float(n) => {
            out.push(0);
            out.extend(n.to_le_bytes());
        }
        Data::Null => out.push(101),
        Data::Bool(b) => out.push(102 + b as u8),
        Data::Array(xs) => {
            out.push(91);
            for x in xs {
                emit(x, out);
            }
            out.push(93);
        }
        Data::Object(entries) => {
            out.push(123);
            for (k, v) in entries {
                emit(Data::String(k), out);
                emit(v, out);
            }
            out.push(125);
        }
    }
}
