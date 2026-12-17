#[path = "../../../src/node115-base/src/posix_recurrence.rs"]
mod posix_recurrence;
use posix_recurrence::{LocalOffset, RecurringOffset, RuleDay, Transition};
use std::io::{self, BufRead};

fn read_transition(arg: &str) -> Transition {
    let values: Vec<&str> = arg.split(',').collect();
    let day = match values[0] {
        "M" => RuleDay::MonthWeekday {
            month: values[1].parse().unwrap(),
            week: values[2].parse().unwrap(),
            weekday: values[3].parse().unwrap(),
        },
        "J" => RuleDay::JulianSkippingLeap(values[1].parse().unwrap()),
        "N" => RuleDay::JulianZeroBased(values[1].parse().unwrap()),
        _ => unreachable!(),
    };
    Transition {
        day,
        seconds: values.last().unwrap().parse().unwrap(),
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let rule = RecurringOffset::new(
        args[2].parse().unwrap(),
        args[3].parse().unwrap(),
        read_transition(&args[4]),
        read_transition(&args[5]),
    )
    .unwrap();
    for line in io::stdin().lock().lines() {
        let timestamp = line.unwrap().parse().unwrap();
        if args[1] == "utc" {
            println!("{}", rule.offset_at_utc(timestamp).unwrap());
        } else {
            match rule.offset_at_local(timestamp).unwrap() {
                LocalOffset::Gap => println!("gap"),
                LocalOffset::Unique(offset) => println!("one {offset}"),
                LocalOffset::Fold { lower, higher } => println!("fold {lower} {higher}"),
            }
        }
    }
}
