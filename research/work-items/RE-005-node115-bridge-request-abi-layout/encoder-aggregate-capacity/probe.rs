use node115_bridge_request_abi::{encoder_word_capacity, word_layout::WordLayout::*};
use std::io::stdin;

fn main() {
    for line in stdin().lines() {
        let layouts = line
            .unwrap()
            .split_whitespace()
            .map(|field| {
                let n = field[1..].parse().unwrap();
                match &field[..1] {
                    "s" => Static(n),
                    "d" => Dynamic(n),
                    "a" => Array(vec![Static(1); n as usize]),
                    _ => unreachable!(),
                }
            })
            .collect::<Vec<_>>();
        match encoder_word_capacity(&layouts) {
            Ok(cap) => println!("{} {}", cap, u64::from(cap) * 32),
            Err(site) => println!("{site:?}"),
        }
    }
}
