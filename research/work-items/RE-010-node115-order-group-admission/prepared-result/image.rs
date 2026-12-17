use admission::{
    prepared::{finish, Checks},
    PreparedRow,
};
use std::io::{self, Write};

struct Allow;
impl Checks for Allow {
    fn shares(&mut self) -> Result<(), u16> {
        Ok(())
    }
    fn owner_exists(&mut self) -> bool {
        true
    }
    fn approval(&mut self, _: &[u8; 20]) -> Option<u64> {
        Some(100)
    }
    fn collect_costs(&mut self, _: &[PreparedRow]) -> Result<(), u16> {
        Ok(())
    }
    fn requirement(&mut self, _: u32) -> Result<u64, u16> {
        Ok(0)
    }
    fn balance(&mut self) -> u64 {
        0
    }
}

fn main() -> io::Result<()> {
    let mut w = io::stdout().lock();
    for seed in 0u8..32 {
        let mode = u32::from(seed % 4);
        let mut input = std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(seed));
        let cap = 0x103040u64 + u64::from(seed);
        let ptr = 0x102030405060u64 + u64::from(seed) * 8;
        let mut rows = [[0; 72]; 2];
        if mode == 1 {
            rows[0][25] = 2;
            rows[0][48] = 1;
        }
        for row in &mut rows {
            row[49] = 1;
        }
        let second = if seed & 4 == 0 { 1u64 << 63 } else { 5 };
        input[24..32].copy_from_slice(&second.to_le_bytes());
        input[40..48].fill(0);
        input[48..56].copy_from_slice(&u64::from(seed).to_le_bytes());
        input[80..84].copy_from_slice(&mode.to_le_bytes());
        input[84..].copy_from_slice(&u32::from(seed).to_le_bytes());
        let mut output = std::array::from_fn(|i| 255 - i as u8 - seed);
        w.write_all(&input)?;
        for word in [cap, ptr, rows.len() as u64] {
            w.write_all(&word.to_le_bytes())?;
        }
        w.write_all(&output)?;
        assert_eq!(
            finish(&input, cap, ptr, &rows, &mut Allow, &mut output),
            Ok(0x1a2)
        );
        w.write_all(&output)?;
    }
    Ok(())
}
