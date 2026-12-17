use node115_fee_active_scaling::secondary_entry;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut raw = [0; 120];
        for (field, out) in line.split_whitespace().zip(raw.chunks_exact_mut(8)) {
            out.copy_from_slice(&field.parse::<u64>().unwrap().to_le_bytes());
        }
        match secondary_entry(&raw) {
            Err(e) => println!("{e:?}"),
            Ok(None) => println!("skip"),
            Ok(Some(s)) => {
                print!("{} {} {} ", s.cursor, s.end, s.remaining);
                for b in s.destination {
                    print!("{b:02x}");
                }
                println!();
            }
        }
    }
}
