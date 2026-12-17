use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for bytes in input.chunks_exact(8) {
        let value = f64::from_le_bytes(bytes.try_into().unwrap());
        assert!(value.is_finite());
        writeln!(out, "{}", zmij::Buffer::new().format_finite(value)).unwrap();
    }
}
