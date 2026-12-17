use node115_slice20_equal::identifier_check::{Input, check};
use std::io::{self, Read, Write};

fn emit(out: &mut Vec<u8>, input: Input, result: bool) -> bool {
    let words = match input {
        Input::Tree {
            root,
            height_word,
            count,
        } => [u64::from(root != 0), 0, root, height_word, count],
        Input::Queue {
            first: [a, b],
            second: [c, d],
        } => [2, a, b, c, d],
    };
    for word in words {
        out.extend(word.to_le_bytes());
    }
    result
}

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    assert_eq!(data.len() % 65, 0);
    let mut out = Vec::new();
    for row in data.chunks_exact(65) {
        let mut short = Vec::new();
        let result = check(
            row.first_chunk().unwrap(),
            |input| emit(&mut out, input, row[64] & 1 != 0),
            |input| emit(&mut short, input, row[64] & 2 != 0),
        );
        out.extend(short);
        out.push(result.into());
    }
    io::stdout().write_all(&out).unwrap();
}
