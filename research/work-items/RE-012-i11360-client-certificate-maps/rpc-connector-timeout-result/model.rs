use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let fields: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let [_, _, capacity, len, _, failure] = fields[..] else {
            panic!()
        };
        let size = 8 + 48 + 24;
        if failure != 0 {
            println!("alloc{size} 8 {size}");
            continue;
        }
        let mut events = vec![format!("alloc{size}"), "log".into()];
        if capacity != 0 {
            events.push(format!("text{capacity}"));
        }
        events.push(format!("box{size}"));
        let result = (3, 0x34);
        println!(
            "{} 0x649e478 {capacity} {len} {} {} 0 1 1 1",
            events.join("/"),
            result.0,
            result.1
        );
    }
}
