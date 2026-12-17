use handoff::timer::{Action, Budget, Clock, Thresholds};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u32>().unwrap());
        let mut budget = Budget::new(fields.next().unwrap() as usize);
        let flags = fields.next().unwrap();
        let mut clock = || {
            Clock(
                fields.next().unwrap() as i32,
                fields.next().unwrap(),
                fields.next().unwrap(),
            )
        };
        let now = clock();
        let thresholds = Thresholds {
            primary: (flags & 1 == 0).then_some(clock()),
            secondary: (flags & 2 == 0).then_some(clock()),
        };
        for _ in 0..3 {
            print!(
                "{}",
                match budget.decide(now, thresholds) {
                    Action::Extract => 'X',
                    Action::Evict => 'E',
                    Action::Keep => 'K',
                }
            );
        }
        println!();
    }
}
