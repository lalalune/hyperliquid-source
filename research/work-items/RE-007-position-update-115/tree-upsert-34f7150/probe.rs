mod tree;
use std::io::{self, Read, Write};
fn main() {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut key = [0; 8];
    let mut data = [0; 4096];
    let mut row = [0; 64];
    while input.read_exact(&mut key).is_ok() {
        input.read_exact(&mut data).unwrap();
        input.read_exact(&mut row).unwrap();
        let old = tree::upsert(&mut data, 8, u64::from_le_bytes(key), row).unwrap();
        output.write_all(&data).unwrap();
        output
            .write_all(&old.unwrap_or_else(|| {
                let mut marker = [0; 64];
                marker[0] = 2;
                marker
            }))
            .unwrap();
    }
}
