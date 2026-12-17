use chain::{locus::*, JsonKeyError, JsonValueRead};
use std::io::{self, Read};

fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let (head, tail) = rest.split_at(18);
        let mut h = head
            .chunks_exact(2)
            .map(|x| u16::from_le_bytes(x.try_into().unwrap()) as usize);
        let (data, t) = tail.split_at(h.next().unwrap());
        rest = t;
        let mut at = h.next().unwrap();
        let mut depth = u8::try_from(h.next().unwrap()).ok();
        let mut result = [0xcc; 0xba0];
        let (kind, line, col) = match read_sequence_chain(data, &mut at, &mut depth).unwrap() {
            SequenceChain::InvalidLength(msg) => {
                let (expected, t) = rest.split_at(h.next().unwrap());
                rest = t;
                assert_eq!(msg.as_bytes(), expected);
                (200, 0, 0)
            }
            SequenceChain::Separator { code, line, column } => (code, line, column),
            SequenceChain::Value(JsonValueRead::InvalidType { error: e, .. }) => {
                (100, e.line, e.column)
            }
            SequenceChain::Value(JsonValueRead::Chain(k)) => match k.result {
                Ok(n) => {
                    store_chain(&mut result, n);
                    (50 + n.tag() as usize, 0, 0)
                }
                Err(JsonKeyError::Unknown(e)) => (0, e.line, e.column),
                Err(JsonKeyError::Syntax { code, line, column }) => (code, line, column),
            },
        };
        if kind != 200 {
            assert_eq!(h.next(), Some(0));
        }
        for x in [at, depth.map_or(256, usize::from), kind, line, col] {
            assert_eq!(x, h.next().unwrap());
        }
        if (50..54).contains(&kind) {
            assert_eq!(result[0xb9a] as usize, kind - 50);
        }
    }
}
