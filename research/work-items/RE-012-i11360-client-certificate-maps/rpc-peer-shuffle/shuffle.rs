use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<usize>().unwrap());
        let cap = fields.next().unwrap();
        let head = fields.next().unwrap();
        let len = fields.next().unwrap();
        let mut slots: Vec<_> = (0..cap).map(|_| fields.next().unwrap()).collect();
        let mut order: Vec<_> = (0..len).map(|i| (head + i) % cap).collect();
        let mut failed = false;
        for end in (1..len).rev() {
            let pick = fields.next().unwrap();
            if pick >= len {
                failed = true;
                break;
            }
            order.swap(end, pick);
        }
        let initial = slots.clone();
        for (i, src) in order.into_iter().enumerate() {
            slots[(head + i) % cap] = initial[src];
        }
        if failed {
            print!("bounds {head} {len} -");
        } else if len == 0 {
            print!("empty {head} 0 -");
        } else {
            print!("pop {} {} {}", (head + 1) % cap, len - 1, slots[head]);
        }
        for word in slots {
            print!(" {word}");
        }
        println!();
    }
}
