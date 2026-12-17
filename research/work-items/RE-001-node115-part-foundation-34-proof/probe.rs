use millis::write_millis_date;
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 9, 0);
    let mut output = io::BufWriter::new(io::stdout().lock());
    for row in input.chunks_exact(9) {
        let ms = u64::from_le_bytes(row[0..8].try_into().unwrap());
        let mut bytes = [row[8]; 16];
        let mut called = false;
        write_millis_date(&mut bytes, ms, |arg| {
            assert_eq!(arg, ms);
            called = true;
            arg ^ 0xabc0_1234_5678_9def
        });
        output.write_all(&bytes).unwrap();
        output.write_all(&[called as u8]).unwrap();
    }
}
