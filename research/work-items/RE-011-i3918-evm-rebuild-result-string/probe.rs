use node115_read_precompile_result::result_string::append_result_string;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<usize> = line.split_whitespace().map(|x| x.parse().unwrap()).collect();
        let (n, prefix, cap, unicode) = (v[0], v[1], v[2], v[3]);
        let mut bytes: Vec<u8> = (0..n).map(|i| ((i * 73 + 19) & 127) as u8).collect();
        if unicode != 0 {
            for pair in bytes.chunks_exact_mut(2) { pair.copy_from_slice(&[0xc3, 0xa9]); }
        }
        let text = std::str::from_utf8(&bytes).unwrap();
        let mut output = Vec::with_capacity(cap);
        output.resize(prefix, 0x71);
        append_result_string(text, &mut output);
        let hex: String = output.iter().map(|x| format!("{x:02x}")).collect();
        println!("{}\t{}", output.capacity(), hex);
    }
}
