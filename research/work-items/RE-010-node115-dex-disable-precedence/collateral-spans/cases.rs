use dex_registry::registry::collect_ring_collateral;
use std::io::{self, Read, Write};
fn main() {
    let mut data = [0; 0x398];
    let mut rows = [[0; 16]; 8];
    let mut stdin = io::stdin().lock();
    let mut out = io::stdout().lock();
    while stdin.read_exact(&mut data).is_ok() {
        stdin.read_exact(rows.as_flattened_mut()).unwrap();
        let values = collect_ring_collateral(&data, &rows).unwrap();
        out.write_all(&[values.len() as u8]).unwrap();
        for v in values {
            out.write_all(&v.to_le_bytes()).unwrap();
        }
    }
}
