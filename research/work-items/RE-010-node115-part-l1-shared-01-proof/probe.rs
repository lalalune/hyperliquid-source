use node115_agent_erase_state::{Moment, advance_sweep};
use std::io::{self, Write};

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for line in io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut time = || {
            Moment::new(
                fields.next().unwrap().parse().unwrap(),
                fields.next().unwrap().parse().unwrap(),
                fields.next().unwrap().parse().unwrap(),
            )
            .unwrap()
        };
        let (a, b) = (time(), time());
        let mut counter = fields.next().unwrap().parse().unwrap();
        match advance_sweep(a, b, &mut counter) {
            Some(old) => writeln!(out, "{old} {counter}"),
            None => writeln!(out, "- {counter}"),
        }
        .unwrap();
    }
}
