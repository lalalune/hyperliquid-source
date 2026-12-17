use node115_position_transition::tree::{Visit, consume_order};
use std::io::{self, Read, Write};
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut buf = data.as_slice();
    let mut out = io::stdout().lock();
    while !buf.is_empty() {
        let n = u64::from_le_bytes(*buf.first_chunk().unwrap()) as usize;
        consume_order(&buf[8..8 + n], |v| {
            let (words, row) = match v {
                Visit::Row {
                    node,
                    height,
                    slot,
                    key,
                    bytes,
                } => ([node, height, slot, key as usize], Some(bytes)),
                Visit::Release { node, size } => ([0, node, size, 0], None),
            };
            for x in words {
                out.write_all(&x.to_le_bytes()).unwrap();
            }
            if let Some(bytes) = row {
                out.write_all(&bytes).unwrap();
            }
        })
        .unwrap();
        buf = &buf[8 + n..];
    }
}
