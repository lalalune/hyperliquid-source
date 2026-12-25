use std::io::{self, BufRead};

fn notify(script: &mut impl Iterator<Item = i64>, events: &mut Vec<&'static str>) -> i64 {
    events.push("w0=1");
    match script.next().unwrap() {
        -11 => {
            events.push("r0=0");
            match script.next().unwrap() {
                -11 | 0.. => notify(script, events),
                other => -other,
            }
        }
        rc if rc >= 0 => 0,
        other => -other,
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut input = line.split_whitespace().map(|v| v.parse::<i64>().unwrap());
        let length = input.next().unwrap() + 1;
        let mut events = vec![];
        let errno = if length == 16 {
            notify(&mut input.chain([8, 8]), &mut events)
        } else {
            0
        };
        let result = if errno == 0 { 0 } else { (errno << 32) | 2 };
        let trace = if events.is_empty() {
            "-".into()
        } else {
            events.join("/")
        };
        println!("{trace} {result} {} {length} 0", u8::from(errno == 0));
    }
}
