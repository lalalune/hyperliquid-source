mod tree;
use std::io::{self, Read, Write};
fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut buf = input.as_slice();
    while !buf.is_empty() {
        let n = buf[0] as usize;
        let active = u64::from_le_bytes(buf[1..9].try_into().unwrap());
        let rows: Vec<_> = buf[9..9 + 72 * n]
            .chunks_exact(72)
            .map(|b| {
                (
                    u64::from_le_bytes(b[..8].try_into().unwrap()),
                    b[8..].try_into().unwrap(),
                )
            })
            .collect();
        buf = &buf[9 + 72 * n..];
        let data = tree::bulk_from_sorted(&rows, active).unwrap();
        io::stdout().write_all(&data).unwrap();
    }
}
