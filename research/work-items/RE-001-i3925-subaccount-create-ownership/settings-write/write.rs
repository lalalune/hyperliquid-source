// MIT. Physical write image at the creation handler's settings entry.
use std::io::{self, Read, Write};

fn same(a: &[u8], b: &[u8]) -> bool {
    let number = |s: &[u8], i: usize| f64::from_le_bytes(s[i..i + 8].try_into().unwrap());
    let tag = |s: &[u8]| u32::from_le_bytes(s[104..108].try_into().unwrap());
    tag(a) == tag(b)
        && (0..40)
            .step_by(8)
            .chain([112])
            .all(|i| number(a, i) == number(b, i))
        && (tag(a) == 0 || (40..104).step_by(8).all(|i| number(a, i) == number(b, i)))
}

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut out = io::stdout().lock();
    for pair in data.chunks(240) {
        let (actor, child) = pair.split_at(120);
        let mut row = [0xcd; 128];
        if !same(actor, child) {
            row[..8].copy_from_slice(&1u64.to_le_bytes());
            row[8..].copy_from_slice(actor);
        }
        out.write_all(&row).unwrap();
    }
}
