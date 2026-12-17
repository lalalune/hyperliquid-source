use node115_fee_active_scaling::{fill_amount, fill_base};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let [raw, tag, candidate, mode, bits] = std::array::from_fn(|_| fields.next().unwrap());
        let base = fill_base(raw, u8::try_from(tag).ok().map(|t| (t, candidate)));
        print!("{base} ");
        match fill_amount(base, mode as u8, f64::from_bits(bits)) {
            Some(v) => println!("{} {}", v.scaled, v.credit),
            None => println!("fail"),
        }
    }
}
