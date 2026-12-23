use node115_signed_action_four_field::delayed_json::{read_string_prefix, StringPrefix::*};
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let bytes: Vec<_> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        let (tag, n, data) = match read_string_prefix(&bytes) {
            Ok(Complete(data, n)) => (
                u8::from(matches!(data, std::borrow::Cow::Owned(_))),
                n,
                data.into_owned(),
            ),
            Ok(Unicode(data, n)) => (3, n, data),
            Err(e) => {
                println!("E{}", e as u8);
                continue;
            }
        };
        print!("{tag}/{n}/");
        for b in data {
            print!("{b:02x}");
        }
        println!();
    }
}
