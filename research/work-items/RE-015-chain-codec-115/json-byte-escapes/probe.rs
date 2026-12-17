use node115_chain_name_codec::{read_chain_key, JsonKeyError};
use std::io::{self, Read};

fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let (header, tail) = rest.split_at(16);
        let mut fields = header
            .chunks_exact(2)
            .map(|v| u16::from_le_bytes(v.try_into().unwrap()) as usize);
        let (input, tail) = tail.split_at(fields.next().unwrap());
        let (payload, tail) = tail.split_at(fields.next().unwrap());
        rest = tail;
        let key = read_chain_key(input, fields.next().unwrap()).unwrap();
        let (tag, code, line, column) = match key.result {
            Ok(name) => (name.tag() as usize, 0, 0, 0),
            Err(JsonKeyError::Unknown(e)) => {
                let spelling = std::str::from_utf8(payload).unwrap();
                assert!(e
                    .message
                    .starts_with(&format!("unknown variant `{spelling}`, expected one of ")));
                (4, e.code, e.line, e.column)
            }
            Err(JsonKeyError::Syntax { code, line, column }) => (4, code, line, column),
        };
        for field in [key.cursor, tag, code, line, column] {
            assert_eq!(field, fields.next().unwrap());
        }
    }
}
