use node115_order_group_admission::conversion::*;
use std::io::{self, Read, Write};

fn main() {
    let mut data = vec![];
    io::stdin().read_to_end(&mut data).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut state = [0x55; 0x4e10];
    for c in data.chunks_exact(50) {
        state[0x60..0x6c].copy_from_slice(&c[..12]);
        state[0x4e04..].copy_from_slice(&c[12..24]);
        state[0x10..0x18].copy_from_slice(&c[24..32]);
        state[0x28..0x30].copy_from_slice(&c[32..40]);
        state[0x4d98..0x4da0].copy_from_slice(&c[40..48]);
        let mut row = [0; 56];
        row[9] = c[48];
        row[0] = c[49];
        let dest = std::array::from_fn(|i| (i as u8) ^ 0xab);
        out.write_all(&match check_activation(&state, &row, dest) {
            Ok(()) => dest,
            Err(image) => image,
        })
        .unwrap();
    }
}
