use node115_nested_certificate_decision::{digest::serialize_message, signer::VoteFrame};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let words: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|w| w.parse().unwrap())
            .collect();
        let message = serialize_message(&VoteFrame {
            hash: [0x33; 32],
            signer: [0x44; 20],
            pair: [words[0], words[1]],
            f30: words[2],
            f38: words[3],
            f40: words[4],
        });
        println!("{} {}", message.len(), message.capacity());
    }
}
