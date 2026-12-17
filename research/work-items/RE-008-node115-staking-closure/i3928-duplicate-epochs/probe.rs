use ring::{search, Search};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let head = fields.next().unwrap() as usize;
        let live = fields.next().unwrap() as usize;
        let needle = fields.next().unwrap();
        let slots = fields.collect::<Vec<_>>();
        match search(&slots, head, live, needle).unwrap() {
            Search::Found { logical_index } => println!("0 {logical_index}"),
            Search::Missing { insertion_index } => println!("1 {insertion_index}"),
        }
    }
}
