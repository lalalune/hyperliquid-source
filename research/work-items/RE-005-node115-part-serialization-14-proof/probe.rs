//! Emit the actual append buffers, including a pre-existing byte.
use node115_replay_forward_frame::append_opaque;
use std::io::{self, Write};

fn main() {
    let mut stdout = io::stdout().lock();
    for arg in std::env::args().skip(1) {
        let len = arg.parse::<usize>().unwrap();
        let payload: Vec<_> = (0..len).map(|i| i as u8).collect();
        let mut out = vec![0xee];
        append_opaque(&mut out, b"0123456789abcdefghij", &payload).unwrap();
        stdout.write_all(&out).unwrap();
    }
}
