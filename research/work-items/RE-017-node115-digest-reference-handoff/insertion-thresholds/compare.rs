use handoff::timer::{Clock, Thresholds};
use std::io::{self, BufRead, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace();
        let mut next = || words.next().unwrap().parse::<u64>().unwrap();
        let clock = Clock(next() as i32, next() as u32, next() as u32);
        let t = Thresholds::from_insertion(clock, f64::from_bits(next())).unwrap();
        for Clock(date, sec, ns) in [t.primary, t.secondary].map(|t| t.unwrap_or(Clock(0, 0, 0))) {
            out.write_all(&date.to_le_bytes()).unwrap();
            out.write_all(&sec.to_le_bytes()).unwrap();
            out.write_all(&ns.to_le_bytes()).unwrap();
        }
    }
}
