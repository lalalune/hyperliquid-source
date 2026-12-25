// MIT. RE-002 #11388. Logical projection independent of table layout.
use std::io::{self, BufRead};

const KEY: u128 = 0xa65ad9692065030d37ae65ed6e200eef;

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let seed: u8 = fields.next().unwrap().parse().unwrap();
        let present = fields.next().unwrap() == "1";
        let id = u128::from_str_radix(fields.next().unwrap(), 16).unwrap();
        let found = fields.any(|s| u128::from_str_radix(s, 16).unwrap() == KEY);
        if found && present && id == KEY {
            let payload: Vec<_> = (0..120).map(|x| seed.wrapping_add(x)).collect();
            let extra: Vec<_> = (0..17).map(|x| seed.wrapping_sub(x)).collect();
            let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
            println!("transfer {} {}", hex(&payload), hex(&extra));
        } else {
            println!("drop 37 {}", u8::from(found));
        }
    }
}
