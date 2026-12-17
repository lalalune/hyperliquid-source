use node115_order_group_admission::conversion::{Converted, ScaleError};
use std::io::{self, Read, Write};
fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 57, 0);
    let mut out = io::BufWriter::new(io::stdout());
    for case in input.chunks_exact(57) {
        let words = match Converted::scale(case[1..].try_into().unwrap(), 10001, case[0]) {
            Ok(v) => [0x1a2, v.price, v.lots, v.size_step, v.trigger_price],
            Err(ScaleError::Status(s)) => [s.into(), 0, 0, 0, 0],
            Err(ScaleError::InvalidDecimals) => [u64::MAX, 0, 0, 0, 0],
        };
        for word in words {
            out.write_all(&word.to_le_bytes()).unwrap();
        }
    }
}
