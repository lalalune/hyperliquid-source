#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/error_body.rs"]
pub mod body;
use body::{
    keys::{Field, Key},
    message::Message,
    *,
};
use std::io::{self, Read, Write};

fn value(id: u8) -> Value<'static, u8> {
    match id {
        0 | 1 => {
            let mut p = [0; 16];
            p[0] = if id == 0 { 7 } else { 3 };
            p[4..8].copy_from_slice(&(-1i32).to_le_bytes());
            Value::Integer(p)
        }
        2 => Value::Text(Message::Bytes(b"x")),
        3 => Value::Text(Message::Bytes(b"\xff")),
        16 => Value::None,
        17 => Value::Some(&Value::Opaque(42)),
        18 => Value::Unit,
        x => Value::Opaque(x),
    }
}

fn main() {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).unwrap();
    let mut rest = buf.as_slice();
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (items, next) = rest[2..].split_at(rest[1] as usize);
        let pairs: Vec<_> = items
            .iter()
            .map(|x| {
                let k = x >> 5;
                (
                    Key {
                        tag: if k == 4 { 2 } else { 1 },
                        byte: k,
                        word: 0,
                        bytes: b"",
                    },
                    value(x & 31),
                )
            })
            .collect();
        let values: Vec<_> = items.iter().map(|x| value(x & 31)).collect();
        let mut call = 0;
        let input = match rest[0] {
            20 => Input::Sequence(&values),
            21 => Input::Map(&pairs),
            _ => Input::Other,
        };
        let result = decode(input, |v| {
            assert_eq!(call, 0);
            call = match v {
                Value::Opaque(x) => *x,
                _ => 99,
            };
            if call == 31 {
                Err(())
            } else {
                Ok(call)
            }
        });
        use Failure::*;
        let status = match result {
            Ok(b) => {
                assert_eq!((b.code, b.message.as_str()), (-1, "x"));
                b.data.unwrap_or(0)
            }
            Err(InvalidType) => 100,
            Err(InvalidKey) => 101,
            Err(Code(_)) => 102,
            Err(Message(_)) => 103,
            Err(Data(_)) => 104,
            Err(Length(n)) => 110 + n as u8,
            Err(Missing(Field::Code)) => 120,
            Err(Missing(Field::Message)) => 121,
            Err(Duplicate(Field::Code)) => 130,
            Err(Duplicate(Field::Message)) => 131,
            Err(Duplicate(Field::Data)) => 132,
            _ => unreachable!(),
        };
        out.extend([status, call]);
        rest = next;
    }
    io::stdout().write_all(&out).unwrap();
}
