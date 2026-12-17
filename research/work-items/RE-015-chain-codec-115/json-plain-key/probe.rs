use node115_chain_name_codec::{read_plain_chain_key, JsonKeyError};
use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut rest = data.as_slice();
    while !rest.is_empty() {
        let (header, tail) = rest.split_at(14);
        let mut words = header
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()) as usize);
        let (input, tail) = tail.split_at(words.next().unwrap());
        rest = tail;
        let key = read_plain_chain_key(input, words.next().unwrap()).unwrap();
        let (tag, code, line, column) = match key.result {
            Ok(name) => (name.tag() as usize, 0, 0, 0),
            Err(JsonKeyError::Unknown(e)) => (4, e.code, e.line, e.column),
            Err(JsonKeyError::Syntax { code, line, column }) => (4, code, line, column),
        };
        for actual in [key.cursor, tag, code, line, column] {
            assert_eq!(actual, words.next().unwrap());
        }
    }
}
