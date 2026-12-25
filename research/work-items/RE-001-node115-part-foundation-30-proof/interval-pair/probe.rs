use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|w| w.parse::<u64>().unwrap());
        let first = words.next().unwrap();
        let flag = u8::try_from(words.next().unwrap()).unwrap();
        let second = words.next().unwrap();
        let mut read = false;
        let mut called = false;
        let result = remainder::paired_interval(
            first,
            || {
                read = true;
                flag
            },
            || {
                called = true;
                second
            },
        );
        println!("{result} {} {}", read as u8, called as u8);
    }
}
