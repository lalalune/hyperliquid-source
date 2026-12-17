use node115_spot_scalar_conversions::accumulate_side_two;
use std::io::{self, Read, Write};

fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut bytes = input.as_slice();
    while let Some((&n, rest)) = bytes.split_first() {
        let mut value: [u8; 104] = rest[..104].try_into().unwrap();
        let end = 104 + usize::from(n) * 648;
        let rows: Vec<[u8; 648]> = rest[104..end]
            .chunks_exact(648)
            .map(|row| row.try_into().unwrap())
            .collect();
        accumulate_side_two(&mut value, &rows);
        out.write_all(&value).unwrap();
        bytes = &rest[end..];
    }
}
