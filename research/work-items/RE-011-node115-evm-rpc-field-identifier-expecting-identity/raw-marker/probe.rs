#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/raw_object.rs"]
pub mod arrays;
use arrays::{decode_detailed, raw, Diagnostic, Fault, Unexpected as U};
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
        let Err(Failure::Data(Error::Map(MapError::Raw(d)))) =
            decode_detailed(Input::Sequence(&slots))
        else {
            panic!("{text:?}")
        };
        encode(&mut out, d);
    }
    io::stdout().write_all(&out).unwrap();
}
fn encode(out: &mut Vec<u8>, d: Diagnostic) {
    for n in [d.line, d.column] {
        out.extend((n as u16).to_le_bytes());
    }
    let (tag, p, bits) = match d.fault {
        Fault::Parse(Syntax(t, p)) => (128 + t, p, 0),
        Fault::Parse(Unsupported(_)) => panic!(),
        Fault::Inner(e, p) => {
            out.push(255);
            out.extend((p as u16).to_le_bytes());
            return encode(out, *e);
        }
        Fault::ExpectedRaw(u, p) => match u {
            U::Bool(x) => (0, p, x as u64),
            U::Unsigned(n) => (1, p, n),
            U::Signed(n) => (2, p, n as u64),
            U::Float(x) => (3, p, x.to_bits()),
            U::Null => (7, p, 0),
            U::Sequence => (10, p, 0),
            U::Map => (11, p, 0),
        },
    };
    out.push(tag);
    out.extend((p as u16).to_le_bytes());
    out.extend(bits.to_le_bytes());
}
