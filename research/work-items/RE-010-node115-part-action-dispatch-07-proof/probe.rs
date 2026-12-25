// Offline trace driver for the production admission API.
use node115_oracle_named_admission::Counts;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap().parse::<u64>().ok();
        let counts = Counts {
            usdt_usdc_px: next(),
            native_px: next(),
            oracle_pxs: next().unwrap(),
            external_perp_pxs: next().unwrap(),
        };
        let mut outcomes = [next().unwrap(), next().unwrap()].into_iter();
        let result = counts.admit(
            |lane, len| {
                print!("p{}-{} ", lane as u16, len);
                match outcomes.next().unwrap() {
                    1 => Err(0xb0),
                    other => Ok(other),
                }
            },
            |outcome, mode, digits| {
                print!("s{mode}-{digits} ");
                match outcome {
                    2 => Err(0xac),
                    3 => Ok(0),
                    _ => Ok(42),
                }
            },
        );
        match result {
            Err(word) => println!("e{word}"),
            Ok(out) => println!(
                "{} {}",
                out.usdt_usdc_px.map_or(0, |v| v.get()),
                out.native_px.map_or(0, |v| v.get())
            ),
        }
    }
}
