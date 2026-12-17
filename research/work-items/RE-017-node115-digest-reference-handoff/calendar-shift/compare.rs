use handoff::timer::Clock;
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for row in io::stdin().lock().lines() {
        let row = row.unwrap();
        let (date, days) = row.split_once(' ').unwrap();
        let c = Clock(date.parse().unwrap(), 123, 456);
        let result = c.shift_days(days.parse().unwrap()).map_or(0, |v| {
            assert_eq!((v.1, v.2), (123, 456));
            v.0
        });
        out.write_all(&result.to_le_bytes()).unwrap();
    }
}
