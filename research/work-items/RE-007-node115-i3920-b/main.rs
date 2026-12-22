use serde::Deserialize;
use std::io::{self, BufRead};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Enabled,
    Disabled,
    Blocked,
}

#[derive(Deserialize)]
struct Fee {
    fs: f64,
    gm: Mode,
}

fn main() {
    for line in io::stdin().lock().lines() {
        let hex = line.unwrap();
        let wire: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i+2], 16).unwrap())
            .collect();
        match rmp_serde::from_slice::<Fee>(&wire) {
            Ok(fee) => println!("{:016x} {}", fee.fs.to_bits(), fee.gm as u8),
            Err(_) => println!("reject"),
        }
    }
}
