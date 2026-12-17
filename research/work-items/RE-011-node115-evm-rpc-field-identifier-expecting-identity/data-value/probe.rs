#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/data.rs"]
pub mod data;
use data::{
    body::{message::Message, Failure, Input, Value::*},
    *,
};
use std::io::{self, Read, Write};
fn main() {
    let mut input = vec![];
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = vec![];
    let text = "δ".to_owned();
    let bytes = vec![65];
    for row in input.chunks_exact(17) {
        let p: [u8; 16] = row[..16].try_into().unwrap();
        let x = u32::from_le_bytes(p[4..8].try_into().unwrap());
        let v = match p[0] {
            0 => Opaque(Extra::Bool(p[1] != 0)),
            1..=8 => Integer(p),
            9 => Opaque(Extra::Float32(f32::from_bits(x))),
            10 => Opaque(Extra::Float64(f64::from_le_bytes(
                p[8..].try_into().unwrap(),
            ))),
            11 => Opaque(Extra::Char(char::from_u32(x).unwrap())),
            12 => Text(Message::String(&text)),
            13 => Text(Message::Str(&text)),
            14 => Text(Message::ByteBuf(&bytes)),
            15 => Text(Message::Bytes(&bytes)),
            16 => None,
            17 => Some(&Unit),
            18 => Unit,
            19 => Opaque(Extra::Newtype),
            20 => Opaque(Extra::Array(&[])),
            21 => Opaque(Extra::Map(&[])),
            _ => unreachable!(),
        };
        let mut code = [0; 16];
        code[0] = 1;
        let run = |slot| {
            let items = [Integer(code), Text(Message::Str("ok")), slot];
            decode_body(Input::Sequence(&items), |_| Err(()))
                .map(|b| b.data)
                .map_err(|e| match e {
                    Failure::Data(e) => e,
                    _ => panic!(),
                })
        };
        let result = match row[16] {
            0 => run(v),
            1 => run(Some(&Some(&v))),
            _ => run(Opaque(Extra::Array(&[v]))),
        };
        let mut value = match result {
            Ok(body) => body,
            Err(e) => {
                out.push(match e {
                    Error::Bytes => 6,
                    Error::Newtype => 9,
                    Error::Map(()) => 21,
                    _ => panic!(),
                });
                continue;
            }
        };
        if row[16] == 2 {
            let std::option::Option::Some(Data::Array(mut a)) = value else {
                panic!()
            };
            assert_eq!(a.len(), 1);
            value = a.pop()
        }
        let std::option::Option::Some(value) = value else {
            out.push(16);
            continue;
        };
        match value {
            Data::Null => out.push(0),
            Data::Bool(b) => out.extend([1, b as u8]),
            Data::Positive(n) => {
                out.extend([2, 0]);
                out.extend(n.to_le_bytes())
            }
            Data::Negative(n) => {
                out.extend([2, 1]);
                out.extend(n.to_le_bytes())
            }
            Data::Float(f) => {
                out.extend([2, 2]);
                out.extend(f.to_le_bytes())
            }
            Data::String(s) => {
                out.extend([3, s.len() as u8]);
                out.extend(s.as_bytes())
            }
            Data::Array(a) => {
                assert!(a.is_empty());
                out.push(4)
            }
            _ => panic!(),
        }
    }
    io::stdout().write_all(&out).unwrap()
}
