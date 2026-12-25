use node115_bridge_request_abi::{normalization::Token, word_layout::WordLayout};
use std::io::stdin;

fn parse(it: &mut impl Iterator<Item = u64>) -> Token {
    let tag = it.next().unwrap() as u8;
    let byte_len = it.next().unwrap();
    let children = (0..it.next().unwrap()).map(|_| parse(it)).collect();
    Token { tag, byte_len, children }
}

fn emit(layout: &WordLayout) {
    use WordLayout::*;
    match layout {
        Static(n) => print!(" 0/{n}"),
        Dynamic(n) => print!(" 2/{n}"),
        StaticGroup(c) | DynamicGroup(c) | Array(c) => {
            let tag = match layout {
                StaticGroup(_) => 1,
                DynamicGroup(_) => 3,
                _ => 4,
            };
            print!(" {tag}/{}", c.len());
            c.iter().for_each(emit);
        }
    }
}

fn main() {
    for line in stdin().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|x| x.parse().unwrap());
        match parse(&mut it).layout() {
            Ok(layout) => emit(&layout),
            Err(e) => print!(" {e:?}"),
        }
        assert_eq!(it.next(), None);
        println!();
    }
}
