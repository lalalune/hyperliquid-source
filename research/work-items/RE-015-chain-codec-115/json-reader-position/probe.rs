use node115_chain_name_codec::JsonChain;
use std::io::{self, Read};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut rest = data.as_slice();
    while !rest.is_empty() {
        let (header, tail) = rest.split_at(40);
        let mut words = header
            .chunks_exact(8)
            .map(|b| usize::from_le_bytes(b.try_into().unwrap()));
        let (input, tail) = tail.split_at(words.next().unwrap());
        rest = tail;
        let JsonChain::Error(mut error) = JsonChain::from("local") else {
            unreachable!()
        };
        error.line = words.next().unwrap();
        error.column = words.next().unwrap();
        let old = std::ptr::from_ref(&*error).addr();
        let message = error.message.as_ptr();
        let replace = error.line == 0;
        let JsonChain::Error(result) = JsonChain::Error(error).with_reader_position(input) else {
            unreachable!()
        };
        assert_eq!(std::ptr::from_ref(&*result).addr() != old, replace);
        assert_eq!(result.message.as_ptr(), message);
        assert_eq!(result.code, 0);
        assert_eq!(result.line, words.next().unwrap());
        assert_eq!(result.column, words.next().unwrap());
    }
}
