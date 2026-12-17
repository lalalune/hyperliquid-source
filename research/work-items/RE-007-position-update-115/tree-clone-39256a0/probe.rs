use node115_position_transition::tree::merge_snapshot;
use std::io::{self, Read, Write};
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut buf = data.as_slice();
    let mut out = io::stdout().lock();
    while !buf.is_empty() {
        let n = u64::from_le_bytes(*buf.first_chunk().unwrap()) as usize;
        let copy = merge_snapshot(&buf[8..8 + n]).unwrap();
        out.write_all(&copy).unwrap();
        buf = &buf[8 + n..];
    }
}
