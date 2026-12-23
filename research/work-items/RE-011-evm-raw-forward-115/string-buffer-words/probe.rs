use node115_raw_hex_decoder::buffer::{string_buffer, write_buffer};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut out = [91, 92, 93, 94];
        if let Some(text) = line.strip_prefix('s') {
            let input: Vec<u8> = text
                .as_bytes()
                .chunks_exact(2)
                .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                .collect();
            if let Ok(v) = string_buffer(&input, &mut out, 99) {
                if !v.is_empty() {
                    let ptr = v.as_ptr() as u64;
                    assert_eq!(out[1], ptr);
                    assert_eq!(out[3], ptr | 1);
                    out[1] = ptr & 1;
                    out[3] = 1;
                }
                for b in v {
                    print!("{b:02x}");
                }
            }
            println!("|{out:?}");
        } else {
            let words: Vec<u64> = line
                .split_whitespace()
                .map(|x| x.parse().unwrap())
                .collect();
            let meta = write_buffer(&mut out, words.try_into().unwrap(), 88);
            println!("{out:?}|{:?}", meta.unwrap_or_default());
        }
    }
}
