use std::io::{self, BufRead};
use node115_notional_collector::{Output, Report, consumer::ConsumerRows};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (mode, values) = line.split_once('|').unwrap();
        let mut words = values.split_whitespace().map(|w| w.parse::<u64>().unwrap());
        let mut rows: Vec<Output> = Vec::new();
        while let Some(key) = words.next() {
            rows.push([key, words.next().unwrap(), words.next().unwrap(), words.next().unwrap()]);
        }
        let view = if mode == "small" {
            Report { rows, stop: None, local_consumed: 0 }.into_small_consumer().unwrap()
        } else { ConsumerRows::from_post_sort(rows) };
        let (tag, kept) = match view {
            ConsumerRows::Flat(rows) => ("flat", rows),
            ConsumerRows::TreeInput(rows) => ("tree", rows),
        };
        print!("{}", tag);
        for row in kept { for word in row { print!(" {word}"); } }
        println!();
    }
}
