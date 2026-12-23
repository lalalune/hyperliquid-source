use codec::DisabledState;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let text = String::from_utf8(bytes).unwrap();
        match DisabledState::visit_str(&text) {
            Ok(tag) => println!("ok {}", tag as u8),
            Err(detail) => println!(
                "err {}",
                detail
                    .0
                    .as_bytes()
                    .iter()
                    .map(|v| format!("{v:02x}"))
                    .collect::<String>()
            ),
        }
    }
}
