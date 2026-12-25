use std::cell::RefCell;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let flag = words.next().unwrap().parse().unwrap();
        let trace = RefCell::new(String::new());
        let slots = words.enumerate().map(|(n, w)| {
            trace.borrow_mut().push_str(&format!("L{n}"));
            (w != "-").then(|| (n, w.parse::<u64>().unwrap()))
        });
        let raw = remainder::scan_interval(
            flag,
            slots,
            |(n, _)| trace.borrow_mut().push_str(&format!("V{n}")),
            |&(n, value)| {
                trace.borrow_mut().push_str(&format!("Q{n}"));
                value
            },
        );
        println!("{raw}:{}", trace.into_inner());
    }
}
