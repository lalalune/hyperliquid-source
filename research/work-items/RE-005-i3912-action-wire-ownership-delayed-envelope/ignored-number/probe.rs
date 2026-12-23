use node115_signed_action_four_field::delayed_json::*;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        match skip_ignored_number(&bytes) {
            None => println!("other"),
            Some(Ok(n)) => println!("{n}"),
            Some(Err(e)) => println!("E{}", e as u8),
        }
    }
}
