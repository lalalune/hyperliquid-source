use node115_order_group_admission::conversion::*;
use std::io::{self, Read, Write};
fn main() {
    let mut bytes = vec![];
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for c in bytes.chunks_exact(43) {
        let word = |i| u64::from_le_bytes(c[i..i + 8].try_into().unwrap());
        let req = PriceCheck {
            upper: word(0),
            basis: word(8),
            lots: word(16),
            asset: 10234,
            weight: word(24),
            user: std::array::from_fn(|i| i as u8 + 2),
        };
        let mut call = [0u8; 45];
        let image = req.notional(std::array::from_fn(|i| i as u8 + 71), |tagged, asset, w| {
            let mut leaf = [0x55; 452];
            leaf[24] = c[40];
            leaf[450..].copy_from_slice(&(if c[41] == 1 { 256u16 } else { 0 }).to_le_bytes());
            let mut ring = [[0x55; 40]; 3];
            ring[1][32] = c[40];
            let tiers = match c[41] {
                0 => TierRows::Tree(None),
                1 | 2 => TierRows::Tree(Some(&leaf)),
                n => TierRows::Ring {
                    storage: &ring,
                    head: if n == 4 { 1 } else { 4 },
                    len: usize::from(n != 3),
                },
            };
            let cap = if c[41] == 6 {
                word(32)
            } else {
                tiers.limit(c[42] != 0, w)
            };
            call[..21].copy_from_slice(&tagged);
            call[21..29].copy_from_slice(&asset.to_le_bytes());
            call[29..37].copy_from_slice(&w.to_le_bytes());
            call[37..].copy_from_slice(&cap.to_le_bytes());
            cap
        });
        out.write_all(&call).unwrap();
        out.write_all(&image).unwrap();
    }
}
