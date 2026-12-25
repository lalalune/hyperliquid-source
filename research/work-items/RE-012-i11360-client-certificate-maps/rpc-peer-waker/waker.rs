use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [state, occupied, concurrent] = fields[..] else {
            panic!()
        };
        let mut stored = if occupied == 1 { 17 } else { 0 };
        let mut events = Vec::new();
        match state {
            0 => {
                events.push("0.41");
                if concurrent == 1 {
                    if stored != 0 {
                        events.push("1.17");
                    }
                    events.push("1.42");
                    stored = 0;
                } else {
                    if stored != 0 {
                        events.push("3.17");
                    }
                    stored = 42;
                }
            }
            2 => events.push("2.41"),
            _ => events.push("-"),
        }
        println!("{state} {stored} {}", events.join(","));
    }
}
