#[path = "../../../src/node115-bridge-request-abi/src/word_layout.rs"]
mod layout;
use layout::WordLayout as W;
use std::io::{self, BufRead};
fn parse<'a>(tokens: &mut impl Iterator<Item=&'a str>) -> W {
    let kind = tokens.next().unwrap();
    let n: u32 = tokens.next().unwrap().parse().unwrap();
    match kind {
        "s" => W::Static(n), "d" => W::Dynamic(n),
        "g" | "t" | "a" => {
            let children = (0..n).map(|_| parse(tokens)).collect();
            match kind { "g" => W::StaticGroup(children), "t" => W::DynamicGroup(children), _ => W::Array(children) }
        },
        _ => panic!("fixture tag"),
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut tokens = line.split_whitespace();
        let tree = parse(&mut tokens);
        assert!(tokens.next().is_none());
        let head = std::panic::catch_unwind(|| tree.head_bytes()).map(|v| v.to_string()).unwrap_or("overflow".into());
        let tail = std::panic::catch_unwind(|| tree.tail_bytes()).map(|v| v.to_string()).unwrap_or("overflow".into());
        println!("{head} {tail}");
    }
}
