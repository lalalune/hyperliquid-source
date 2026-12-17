mod tree;
use std::io::{self, Read, Write};
fn main() {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut header = [0; 32];
    while input.read_exact(&mut header).is_ok() {
        let mut image = header.to_vec();
        let mut count = [0; 2];
        input.read_exact(&mut count).unwrap();
        for _ in 0..u16::from_le_bytes(count) {
            let mut key = [0; 8];
            let mut row = [0; 64];
            input.read_exact(&mut key).unwrap();
            input.read_exact(&mut row).unwrap();
            let old = tree::upsert_growing(&mut image, 8, u64::from_le_bytes(key), row).unwrap();
            output.write_all(&image).unwrap();
            output
                .write_all(&old.unwrap_or_else(|| {
                    let mut marker = [0; 64];
                    marker[0] = 2;
                    marker
                }))
                .unwrap();
        }
    }
}
