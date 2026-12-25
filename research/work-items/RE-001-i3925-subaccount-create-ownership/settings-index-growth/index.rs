// MIT. Rebuild the child index in old physical order, then insert one key.
use std::io::{self, Read, Write};
fn main() {
    let mut raw = Vec::new();
    io::stdin().read_to_end(&mut raw).unwrap();
    let mut words = raw
        .chunks_exact(8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()) as usize);
    let n = words.next().unwrap();
    let size = (2 * n).max(4);
    let mut order: Vec<_> = words
        .by_ref()
        .take(n)
        .filter(|&v| v != usize::MAX)
        .collect();
    let hashes: Vec<_> = words.collect();
    order.push(order.len());
    let mut index = vec![0u64; size];
    let mut tags = vec![255; size.max(16)];
    for i in order {
        let h = hashes[i];
        let mut start = h % size;
        for step in 1..=size {
            if let Some(lane) = (0..16)
                .map(|l| (start + l) % size)
                .find(|&l| tags[l] == 255)
            {
                tags[lane] = (h >> 57) as u8;
                index[size - 1 - lane] = i as u64;
                break;
            }
            start = (start + 16 * step) % size;
        }
    }
    tags.extend_from_within(..size.min(16));
    let mut out = io::stdout().lock();
    for value in index {
        out.write_all(&value.to_le_bytes()).unwrap();
    }
    out.write_all(&tags).unwrap();
}
