use node115_block_handle_codec::{to_string_bytes, BlockHandle};
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (offset, size) = line.split_once(' ').unwrap();
        let handle = BlockHandle {
            offset: offset.parse().unwrap(),
            size: size.parse().unwrap(),
        };
        for hex in [false, true] {
            let bytes = to_string_bytes(handle, hex);
            out.write_all(&[u8::try_from(bytes.len()).unwrap()])
                .unwrap();
            out.write_all(&bytes).unwrap();
        }
    }
}
