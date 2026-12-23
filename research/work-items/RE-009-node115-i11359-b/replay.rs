// SPDX-License-Identifier: MIT
use std::io::{self, Read, Write};

#[repr(u8)]
enum Failure {
    Past = 1,
    Frozen,
    Round,
    Parent,
    Time,
    Count,
    Feature,
}

fn word(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

fn clock(data: &[u8]) -> (i32, u32, u32) {
    let part = |i| u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
    (part(0) as i32, part(4), part(8))
}

// Separate nonaliasing projections of state, header and body.
fn begin(s: &mut [u8], h: &[u8], body: &[u8]) -> Result<(), Failure> {
    let height = word(s, 0x28);
    if word(s, 0x10e8) == 1 {
        let stop = word(s, 0x10f0);
        if height > stop {
            return Err(Failure::Past);
        }
        if height == stop {
            return Err(Failure::Frozen);
        }
    }
    let round = word(h, 0x18);
    let parent = word(h, 0x20);
    if round <= parent {
        return Err(Failure::Round);
    }
    if parent != word(s, 0x30) {
        return Err(Failure::Parent);
    }
    if s[0x18..0x28] != h[0x28..0x38] {
        return Err(Failure::Time);
    }
    if word(h, 0x10) != word(body, 0x10) {
        return Err(Failure::Count);
    }
    if s[0xb9a] != 3 {
        return Err(Failure::Feature);
    }
    if clock(&h[0x38..]) > clock(&s[0x60..]) {
        s.copy_within(0x60..0x6c, 0x6c);
        s[0x60..0x6c].copy_from_slice(&h[0x38..0x44]);
    }
    s[0..8].fill(0);
    s[0x28..0x30].copy_from_slice(&height.saturating_add(1).to_le_bytes());
    for loc in [0x30, 0xe08, 0xf28] {
        s[loc..loc + 8].copy_from_slice(&round.to_le_bytes());
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    for record in buf.chunks(0x10f8 + 0x44 + 0x18) {
        assert_eq!(record.len(), 0x10f8 + 0x44 + 0x18);
        let (src, rest) = record.split_at(0x10f8);
        let (header, body) = rest.split_at(0x44);
        let mut state = src.to_vec();
        let result = begin(&mut state, header, body);
        out.write_all(&[result.err().map_or(0, |e| e as u8)])?;
        out.write_all(&state)?;
    }
    out.flush()
}
