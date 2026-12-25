// Independent offline prediction for a fresh timer on a running driver.
use std::io::{self, BufRead};

fn classify(deadline: u64, elapsed: u64) -> String {
    if deadline <= elapsed {
        return "ready".into();
    }
    // Select the highest differing group of six bits, capped at the last tier.
    let tier = ((deadline ^ elapsed).ilog2() / 6).min(5);
    let bucket = (deadline >> (tier * 6)) % 64;
    format!("{tier}/{bucket}")
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (end, now) = line.split_once(' ').unwrap();
        println!("{}", classify(end.parse().unwrap(), now.parse().unwrap()));
    }
}
