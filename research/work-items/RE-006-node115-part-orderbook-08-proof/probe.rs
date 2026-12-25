use node115_mid_market_plan::WideOrder;
use std::io::{self, BufRead};

#[no_mangle]
#[inline(never)]
pub fn project(q: i64, word: u64, mode: u8, enabled: bool) -> Option<WideOrder> {
    WideOrder::from_quantity(q, enabled.then_some((word, mode)))
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        match project(
            fields.next().unwrap().parse().unwrap(),
            fields.next().unwrap().parse().unwrap(),
            fields.next().unwrap().parse().unwrap(),
            fields.next().unwrap() == "1",
        ) {
            Some(o) => println!("{} {} {}", o.side, o.size, u8::from(o.scaled)),
            None => println!("trap"),
        }
    }
}
