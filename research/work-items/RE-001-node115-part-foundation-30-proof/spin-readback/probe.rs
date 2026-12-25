use remainder::{read_spin_limit, set_spin_limit};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut value = 600;
        let accepted = set_spin_limit(&mut value, fields.next().unwrap().as_bytes());
        let mut number = || fields.next().unwrap().parse::<usize>().unwrap();
        let flags = number();
        let mut size = number();
        let mut dst = [0xa5; 8];
        let result = read_spin_limit(
            value,
            (flags & 1 != 0).then_some(&mut dst),
            (flags & 2 != 0).then_some(&mut size),
            flags & 4 != 0,
            number(),
        );
        println!("{accepted} {result} {size} {:016x}", u64::from_le_bytes(dst));
    }
}
