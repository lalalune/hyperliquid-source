use node115_raw_hex_decoder::decode_into;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut slot = [0xa5; 24];
        let input: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let result = decode_into(&input, &mut slot);
        if let Ok(bytes) = &result {
            if !bytes.is_empty() {
                assert_eq!(slot[8..16], bytes.as_ptr().addr().to_le_bytes());
                slot[8..16].fill(0);
            }
        }
        for b in slot {
            print!("{b:02x}");
        }
        println!();
    }
}
