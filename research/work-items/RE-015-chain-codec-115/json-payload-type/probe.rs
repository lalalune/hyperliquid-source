use node115_chain_name_codec::{read_chain_value_detailed, JsonValueRead};
use std::io::{self, Read};

fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut data = bytes.as_slice();
    while !data.is_empty() {
        let (header, rest) = data.split_at(14);
        let mut words = header
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()) as usize);
        let (input, rest) = rest.split_at(words.next().unwrap());
        let (message, rest) = rest.split_at(words.next().unwrap());
        data = rest;
        let offset = words.next().unwrap();
        let Some(JsonValueRead::InvalidType { cursor, error }) =
            read_chain_value_detailed(input, offset, Some(2))
        else {
            panic!("missing diagnostic");
        };
        for actual in [cursor, error.code, error.line, error.column] {
            assert_eq!(actual, words.next().unwrap());
        }
        assert_eq!(error.message.as_bytes(), message);
    }
}
