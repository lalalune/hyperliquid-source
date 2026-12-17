use node115_order_group_admission::conversion::*;
use std::io::{self, Read, Write};
fn main() {
    let mut bytes = vec![];
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut marks = vec![[0x31; 96]; 10000];
    for (i, m) in marks.iter_mut().enumerate() {
        m[32..40].copy_from_slice(&(200 + i as u64).to_le_bytes());
    }
    for c in bytes.chunks_exact(42) {
        let word = |i| u64::from_le_bytes(c[i..i + 8].try_into().unwrap());
        let mut row = [0; 56];
        row[0] = c[40];
        row[9] = c[41];
        row[16..24].copy_from_slice(&(word(24) * 100).to_le_bytes());
        row[24..32].copy_from_slice(&(word(32) * 100000000).to_le_bytes());
        if row[9] != 2 {
            row[1] = 25;
        }
        let scaled = Converted::scale(&row, word(0), 0).unwrap();
        let mut dest = [0xab; 112];
        let mut fields = [0; 68];
        let tag = match scaled.price_route(
            &row,
            [0x71; 20],
            word(8),
            &marks[..word(16) as usize],
            dest,
        ) {
            Err(RouteError::DexBounds) => 0,
            Err(RouteError::MarkBounds) => 1,
            Err(_) => 2,
            Ok(PriceRoute::Reject(image)) => {
                dest = image;
                3
            }
            Ok(PriceRoute::Trigger { mark }) => {
                fields[..8].copy_from_slice(&mark.to_le_bytes());
                4
            }
            Ok(PriceRoute::Limit { reference, check }) => {
                fields[..8].copy_from_slice(&reference.to_le_bytes());
                if let Some(q) = check {
                    for (chunk, x) in fields[8..48]
                        .chunks_exact_mut(8)
                        .zip([q.upper, q.basis, q.asset, q.lots, q.weight])
                    {
                        chunk.copy_from_slice(&x.to_le_bytes());
                    }
                    fields[48..].copy_from_slice(&q.user);
                    6
                } else {
                    5
                }
            }
        };
        out.write_all(&[tag]).unwrap();
        out.write_all(&fields).unwrap();
        out.write_all(&dest).unwrap();
    }
}
