use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap();
        match ratio::lanes(
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
            next().parse().unwrap(),
        ) {
            Err(ratio::Stop::Prefix(stop)) => println!("{stop:?}"),
            Err(ratio::Stop::ZeroDivisor) => println!("div0"),
            Ok(v) => println!("{:016x} {}", v.ratio.to_bits(), v.margin.selected),
        }
    }
}
