use node115_consensus::voting::proposal_order::ProposalOrderKey as Key;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_ascii_whitespace();
        let key = Key(
            it.next().unwrap().parse().unwrap(),
            it.next().unwrap().parse().unwrap(),
            it.next().unwrap().parse().unwrap(),
        );
        let Key(date, seconds, nanos) = key.proposal_deadline();
        println!("{date} {seconds} {nanos}");
    }
}
