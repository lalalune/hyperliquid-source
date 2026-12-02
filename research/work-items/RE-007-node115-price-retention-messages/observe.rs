use std::collections::BTreeMap;
use std::io::{self, BufRead};
use node115_price_list_retain::{CapContext, Price, Sizes};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace();
        let asset: u64 = args.next().unwrap().parse().unwrap();
        let lane: usize = args.next().unwrap().parse().unwrap();
        let source: u8 = args.next().unwrap().parse().unwrap();
        let multiplier: i64 = args.next().unwrap().parse().unwrap();
        let sizes = BTreeMap::from([(asset, 1)]);
        let mut ctx = CapContext { sizes: Sizes::Tree(&sizes), book_totals: None, cap_word: 0 };
        let mut lists = [vec![], vec![], vec![]];
        lists[lane].push(Price { asset, multiplier });
        let mut messages = Vec::new();
        ctx.retain(&mut lists, source, &mut messages, |_, _| {}).unwrap();
        println!("{}", lists[lane].len());
        for message in messages { println!("{message}"); }
    }
}
