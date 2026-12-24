// MIT. Independent projection of a collision cluster in a 64-bucket table.
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = io::stdout().lock();
    assert_eq!(input.len() % 152, 0);
    for case in input.chunks_exact(152) {
        let (n, start, deleted, hit) = (case[0] as usize, case[1] as usize, case[2], case[3]);
        let hash = u64::from_le_bytes(case[4..12].try_into().unwrap());
        let mut controls = [255u8; 64];
        let mut indices = [255u8; 64];
        let mut rows = vec![[0xadu8; 256]; n + 1];
        for i in 0..n {
            let slot = (start + i) % 64;
            controls[slot] = (hash >> 57) as u8;
            indices[slot] = i as u8;
            rows[i][224..252].copy_from_slice(&case[4..32]);
            if hit as usize != i {
                rows[i][232 + i % 20] ^= 1 + (i / 20) as u8;
            }
        }
        if deleted != 0 {
            controls[(start + n) % 64] = 128;
        }
        let existing = rows[..n].iter().position(|r| r[232..252] == case[12..32]);
        let index = existing.unwrap_or(n);
        let mut len = n;
        let mut growth = 56 - n - deleted as usize;
        if existing.is_none() {
            let slot = (start + n) % 64;
            growth -= usize::from(controls[slot] == 255);
            controls[slot] = (hash >> 57) as u8;
            indices[slot] = n as u8;
            len += 1;
            let row = &mut rows[index];
            row.fill(0xcd); // fixture stack fill for uninitialized bytes
            row[128..197].fill(0);
            row[136] = 8;
            row[168] = 8;
            row[196] = 0;
            row[224..252].copy_from_slice(&case[4..32]);
        }
        let row = &mut rows[index];
        row[..8].copy_from_slice(&1u64.to_le_bytes());
        row[8..128].copy_from_slice(&case[32..]);
        out.write_all(&[index as u8, len as u8, growth as u8, len as u8])
            .unwrap();
        out.write_all(&controls).unwrap();
        out.write_all(&controls[..16]).unwrap();
        out.write_all(&indices).unwrap();
        for r in rows {
            out.write_all(&r).unwrap();
        }
    }
}
