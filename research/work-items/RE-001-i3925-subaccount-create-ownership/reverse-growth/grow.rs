// MIT. Rebuild a full index in physical scan order, then insert one new row.
// Input: bucket count, row count, reverse indices, controls, rows including append.
use std::io::{self, Read, Write};
fn word(b: &[u8]) -> usize {
    usize::from_le_bytes(b[..8].try_into().unwrap())
}
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let n = word(&data);
    let len = word(&data[8..]);
    let (slots, rest) = data[16..].split_at(8 * n);
    let (ctrl, rows) = rest.split_at(n);
    assert_eq!(rows.len(), 48 * (len + 1));
    let size = if n == 1 { 4 } else { 2 * n };
    let mut result = vec![0xa5; 9 * size + 16];
    let (dst, tags) = result.split_at_mut(8 * size);
    tags.fill(255);
    let live = ctrl
        .iter()
        .enumerate()
        .filter(|(_, t)| **t < 128)
        .map(|(i, _)| word(&slots[8 * (n - 1 - i)..]));
    for index in live.chain([len]) {
        let h = word(&rows[index * 48..]);
        let mut home = h % size;
        let mut skip = 0;
        let pos = loop {
            if let Some(place) = (0..16).map(|j| (home + j) % size).find(|&p| tags[p] == 255) {
                break place;
            }
            skip += 16;
            home = (home + skip) % size;
            assert!(skip < size);
        };
        let offset = 8 * (size - 1 - pos);
        dst[offset..offset + 8].copy_from_slice(&index.to_le_bytes());
        tags[pos] = (h >> 57) as u8;
        if pos < 16 {
            tags[size.max(16) + pos] = tags[pos];
        }
    }
    io::stdout().write_all(&result).unwrap();
}
