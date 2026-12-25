use node115_sub256_borrow::checked_residual;
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 120, 0);
    let mut out = io::stdout().lock();
    for row in input.chunks_exact(120) {
        let word = |i: usize| row[i..i + 32].try_into().unwrap();
        let small = |i: usize| u64::from_le_bytes(row[i..i + 8].try_into().unwrap());
        let result = checked_residual(word(0), small(32), word(40), small(72), small(80), word(88));
        out.write_all(&[result.is_some() as u8]).unwrap();
        out.write_all(&result.unwrap_or_default()).unwrap();
    }
}
