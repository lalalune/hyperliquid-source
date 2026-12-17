// Independently authored MIT. Logical exponent projections, not native ABI.
use std::io::{self, Write};
fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut table = [0.0_f64; 256];
    let mut power = 1.0;
    for value in &mut table { *value = power; power *= 10.0; }
    for value in table { out.write_all(&value.to_le_bytes()).unwrap(); }
    for decimals in 0_u16..256 {
        let projection = if decimals < 7 { [1, (6 - decimals) as u8] } else { [0, 0] };
        out.write_all(&projection).unwrap();
    }
    for quote in 0_u16..256 {
        for base in 0_u16..256 {
            let projection = (quote as u8).checked_sub(base as u8)
                .map(|index| [1, index]).unwrap_or([0, 0]);
            out.write_all(&projection).unwrap();
        }
    }
    for raw in [0_u64, 1, (1<<53)-1, 1<<53, (1<<53)+1, 1<<63, u64::MAX] {
        for divisor in table {
            out.write_all(&((raw as f64) / divisor).to_le_bytes()).unwrap();
        }
    }
}
