use node115_chain_name_codec::{
    read_chain_field, ChainFieldRead::*, ChainName, JsonKeyError, JsonValueRead,
};
use std::io::{self, Read};
fn main() {
    let mut bytes = Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let (head, tail) = rest.split_at(20);
        let mut h = head
            .chunks_exact(2)
            .map(|x| u16::from_le_bytes(x.try_into().unwrap()) as usize);
        let (data, t) = tail.split_at(h.next().unwrap());
        rest = t;
        let mut at = h.next().unwrap();
        let mut depth = u8::try_from(h.next().unwrap()).ok();
        let mut slot = ChainName::from_tag(h.next().unwrap() as u8);
        let key = std::str::from_utf8(&data[1..at - 1]).unwrap();
        let (kind, line, col) = match read_chain_field(key, data, &mut at, &mut depth, &mut slot) {
            Some(Other) => (200, 0, 0),
            Some(Duplicate(msg)) => {
                assert_eq!(msg.as_bytes(), b"duplicate field `chn`");
                (201, 0, 0)
            }
            None => (255, 0, 0),
            Some(Value(JsonValueRead::InvalidType { error: e, .. })) => (100, e.line, e.column),
            Some(Value(JsonValueRead::Chain(k))) => match k.result {
                Ok(n) => (50 + n.tag() as usize, 0, 0),
                Err(JsonKeyError::Unknown(e)) => (0, e.line, e.column),
                Err(JsonKeyError::Syntax { code, line, column }) => (code, line, column),
            },
        };
        for x in [
            at,
            depth.map_or(256, usize::from),
            kind,
            line,
            col,
            slot.map_or(4, |x| x.tag() as usize),
        ] {
            assert_eq!(x, h.next().unwrap());
        }
    }
}
