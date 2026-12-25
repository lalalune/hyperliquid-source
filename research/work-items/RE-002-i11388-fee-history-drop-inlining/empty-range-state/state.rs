// MIT. RE-002 #11388. Normal resolution, positive admitted requests.
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let row: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let [selector, explicit, tip, count, context, extensions] = row[..] else {
            panic!()
        };
        let height = if selector == 5 { explicit } else { tip };
        let end = height.checked_add(1).unwrap();
        let n = count
            .min(5)
            .saturating_sub(u64::from(selector == 4))
            .min(end);
        let first = end - n;
        if n == 0 {
            println!("{first} {height} error 9 1 00000");
        } else {
            println!("{first} {height} lookup {context} {extensions} 0 11111");
        }
    }
}
