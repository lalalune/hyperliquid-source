#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/data_map.rs"]
pub mod visitor;
use std::io::{self, Read, Write};
use visitor::{
    data::{
        body::{message::Message::*, Failure, Input, Value::*},
        *,
    },
    *,
};
fn main() {
    let mut input = vec![];
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = vec![];
    let marker = "$serde_json::private::RawValue".to_owned();
    let mutations: Vec<_> = (0..30)
        .map(|i| {
            let mut b = marker.as_bytes().to_vec();
            b[i] ^= 1;
            std::string::String::from_utf8(b).unwrap()
        })
        .collect();
    let k = b"x".to_vec();
    let literal = "true".to_owned();
    for row in input.chunks_exact(7) {
        let mut calls = 0;
        let pairs: Vec<_> = row[1..]
            .chunks_exact(2)
            .take(row[0] as usize)
            .map(|p| {
                let key = match p[0] {
                    0 => Text(Str("x")),
                    1 => Text(Str("y")),
                    2 => Text(Str(&marker)),
                    3 => Text(String(&marker)),
                    4 => Text(Bytes(b"x")),
                    5 => Text(ByteBuf(&k)),
                    6 => Text(Bytes(&[255])),
                    7 => Unit,
                    8 => Text(Bytes(marker.as_bytes())),
                    9 => Text(Str("")),
                    n => Text(Str(&mutations[n as usize - 10])),
                };
                let value = match p[1] {
                    0 => Unit,
                    1 => Text(Str("false")),
                    2 => Text(String(&literal)),
                    3 => Text(Str("!")),
                    4 => Text(Bytes(b"false")),
                    5 => Opaque(Extra::Newtype),
                    _ => unreachable!(),
                };
                (key, value)
            })
            .collect();
        let mut code = [0; 16];
        code[0] = 1;
        let values = [Integer(code), Text(Str("m")), Opaque(Extra::Map(&pairs))];
        let result = decode(Input::Sequence(&values), |s| {
            calls += 1;
            match s {
                "true" => Ok(Data::Bool(true)),
                "false" => Ok(Data::Bool(false)),
                "!" => Err(()),
                _ => panic!(),
            }
        });
        out.push(calls);
        match result {
            Err(Failure::Data(Error::Map(e))) => out.push(match e {
                MapError::FirstKey => 1,
                MapError::LaterKeyType => 2,
                MapError::LaterKeyBytes => 3,
                MapError::RawType => 4,
                MapError::Raw(()) => 5,
                MapError::Trailing(n) => 10 + n as u8,
                MapError::Bytes => 6,
                MapError::Newtype => 7,
                _ => panic!(),
            }),
            Ok(b) => match b.data.unwrap() {
                Data::Bool(x) => out.push(20 + x as u8),
                Data::Object(obj) => {
                    out.push(30 + obj.len() as u8);
                    for (key, v) in obj {
                        out.push(key.len() as u8);
                        out.extend(key.as_bytes());
                        out.push(match v {
                            Data::Null => 0,
                            Data::String(s) => match s.as_str() {
                                "false" => 1,
                                "true" => 2,
                                "!" => 3,
                                _ => panic!(),
                            },
                            _ => panic!(),
                        });
                    }
                }
                _ => panic!(),
            },
            _ => panic!(),
        }
    }
    io::stdout().write_all(&out).unwrap()
}
