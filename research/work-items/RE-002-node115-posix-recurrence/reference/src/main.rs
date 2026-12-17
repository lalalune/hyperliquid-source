use chrono::{DateTime, Local, LocalResult, TimeZone};
use std::io::{self, BufRead};
fn main() {
    let local = std::env::args().nth(1).as_deref() == Some("local");
    for line in io::stdin().lock().lines() {
        let timestamp: i64 = line.unwrap().parse().unwrap();
        let date = DateTime::from_timestamp(timestamp, 0).unwrap();
        if !local {
            println!("{}", date.with_timezone(&Local).offset().local_minus_utc());
        } else {
            match Local.from_local_datetime(&date.naive_utc()) {
                LocalResult::None => println!("gap"),
                LocalResult::Single(dt) => println!("one {}", dt.offset().local_minus_utc()),
                LocalResult::Ambiguous(a, b) => println!(
                    "fold {} {}",
                    a.offset().local_minus_utc(),
                    b.offset().local_minus_utc()
                ),
            }
        }
    }
}
