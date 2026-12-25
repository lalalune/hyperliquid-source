use std::{io::stdin, time::Duration};

fn main() {
    for line in stdin().lines() {
        let line = line.unwrap();
        let f: Vec<_> = line.split_whitespace().collect();
        let second: u64 = f[1].parse().unwrap();
        let nanos: u32 = f[2].parse().unwrap();
        let timeout = match f[5] {
            "-" => Duration::from_secs(if f[0] == "0" { 5 } else { 60 }),
            value => Duration::from_secs_f64(value.parse().unwrap()),
        };
        print!("2 333 {} {} ", timeout.as_secs(), timeout.subsec_nanos());
        if nanos >= 1_000_000_000 {
            println!("invalid");
            continue;
        }
        let deadline = Duration::new(second, nanos).checked_add(timeout);
        match deadline {
            Some(t) if t.as_secs() <= i64::MAX as u64 => {
                if f[4] == "1" {
                    println!("context");
                } else {
                    println!("{} 2 {} {}", f[3], t.as_secs(), t.subsec_nanos());
                }
            }
            _ => println!("fallback"),
        }
    }
}
