use node115_owned_selector::OwnedSelector;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let mut input: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let result = OwnedSelector::parse(&input);
        for byte in &mut input {
            *byte ^= 0xff;
        }
        for fill in [0xa5, 0x5a] {
            let mut prefix = [fill; 32];
            result.write_prefix(&mut prefix);
            if let OwnedSelector::Copied(bytes) = &result {
                assert_eq!(bytes.len(), input.len());
                assert!(bytes.iter().zip(&input).all(|(&a, &b)| a == !b));
                if !bytes.is_empty() {
                    assert_ne!(bytes.as_ptr(), input.as_ptr());
                    assert_eq!(&prefix[16..24], &(bytes.as_ptr() as u64).to_le_bytes());
                    // Normalize only the independently checked allocation address.
                    prefix[16..24].fill(0);
                }
            }
            for b in prefix {
                print!("{b:02x}");
            }
        }
        println!();
    }
}
