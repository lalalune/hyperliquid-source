#[path = "../../../../src/node115-evm-rpc-field-identifier-expecting/message.rs"]
mod message;
use message::{Message, MessageError};
use std::io::{self, Read, Write};

fn main() {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).unwrap();
    let mut out = Vec::new();
    let mut rest = buf.as_slice();
    while !rest.is_empty() {
        let (b, next) = rest[2..].split_at(rest[1] as usize);
        let v = b.to_vec();
        let s;
        let m = match rest[0] {
            12 => {
                s = String::from_utf8(v.clone()).unwrap();
                Message::String(&s)
            }
            13 => Message::Str(std::str::from_utf8(b).unwrap()),
            14 => Message::ByteBuf(&v),
            15 => Message::Bytes(b),
            _ => Message::Other,
        };
        match m.decode() {
            Ok(copy) => {
                assert_eq!(copy.capacity(), b.len());
                out.push(0);
                out.extend(copy.as_bytes());
            }
            Err(MessageError::InvalidBytes(original)) => {
                out.push(6);
                out.extend(original);
            }
            Err(MessageError::InvalidType) => out.push(255),
        }
        rest = next;
    }
    io::stdout().write_all(&out).unwrap();
}
