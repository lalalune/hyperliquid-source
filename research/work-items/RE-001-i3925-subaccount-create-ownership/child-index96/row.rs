// MIT. Logical row search independent of the physical probe order.
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let (token, rest) = input.split_at(8);
    let (child, stored) = rest.split_at(20);
    let mut rows = stored.to_vec();
    let pos = rows.chunks_exact(96).position(|r| &r[72..92] == child);
    let index = pos.unwrap_or_else(|| {
        let index = rows.len() / 96;
        let mut row = [0u8; 96];
        row[..8].copy_from_slice(token);
        row[56..60].copy_from_slice(&0xf6401au32.to_le_bytes());
        row[69] = 2;
        // Preserve the fixture fill in unwritten bytes.
        row[71] = 0xcd;
        row[72..92].copy_from_slice(child);
        row[92..].fill(0xcd);
        rows.extend(row);
        index
    });
    let mut out = io::stdout().lock();
    out.write_all(&(index * 96 + 8).to_le_bytes()).unwrap();
    out.write_all(&rows).unwrap();
}
