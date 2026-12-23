// MIT. In-place restoration of a reverse map with >=16 buckets.
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut bytes = input.as_slice();
    let mut word = || {
        let (v, rest) = bytes.split_at(8);
        bytes = rest;
        u64::from_le_bytes(v.try_into().unwrap()) as usize
    };
    let n = word();
    let len = word();
    assert!(n.is_power_of_two() && n >= 16 && len < 7 * n / 16);
    let mut ids: Vec<_> = (0..n).map(|_| word()).collect();
    ids.reverse();
    let mut tags: Vec<_> = bytes[..n]
        .iter()
        .map(|&b| if b < 128 { 128u8 } else { 255 })
        .collect();
    let rows = &bytes[n..];
    let mask = n - 1;
    for src in 0..n {
        while tags[src] == 128 {
            let start = ids[src] * 48;
            let hash = u64::from_le_bytes(rows[start..start + 8].try_into().unwrap());
            let home = hash as usize & mask;
            let dst = (0..n / 16)
                .flat_map(|group| {
                    let base = home + 8 * group * (group + 1);
                    (base..base + 16).map(|i| i & mask)
                })
                .find(|&i| tags[i] >= 128)
                .unwrap();
            let group = |i: usize| ((i + n - home) & mask) / 16;
            let tag = (hash >> 57) as u8;
            if group(src) == group(dst) {
                tags[src] = tag;
            } else {
                match std::mem::replace(&mut tags[dst], tag) {
                    255 => {
                        tags[src] = 255;
                        ids[dst] = ids[src];
                    }
                    128 => ids.swap(src, dst),
                    _ => unreachable!(),
                }
            }
        }
    }
    let mut out = io::stdout().lock();
    for i in ids.iter().rev() {
        out.write_all(&i.to_le_bytes()).unwrap();
    }
    out.write_all(&tags).unwrap();
    out.write_all(&tags[..16]).unwrap();
}
