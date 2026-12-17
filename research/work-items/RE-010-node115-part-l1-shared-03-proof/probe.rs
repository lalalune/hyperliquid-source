use node115_nonce_key_decode::sequence::tracker::ignore_value;
use std::io::{self, Write};

fn main() {
    let mut flags = Vec::new();
    for slot in 0..5 {
        for byte in 0..=255 {
            let mut token = *br#""\u0000""#;
            token[2 + slot] = byte;
            // Simple escapes leave four ordinary digits before the quote.
            flags.push((ignore_value(&token, 0, 1) == Some(token.len())) as u8);
        }
    }
    io::stdout().write_all(&flags).unwrap();
}
