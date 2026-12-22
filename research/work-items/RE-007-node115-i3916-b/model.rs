// MIT. Main, unflagged, explicit quarter width. Timestamp origin is the timed quote.
use std::io::{self, BufRead};

fn main() {
    for row in io::stdin().lock().lines() {
        let line = row.unwrap();
        let fields: Vec<u64> = line.split_whitespace().map(|x| x.parse().unwrap()).collect();
        let [side, limit, bid, ask, timed, seconds, nanos] = fields[..] else { panic!() };
        let price = match side {
            0 if ask != 0 => limit.min(ask),
            1 => limit.max(bid),
            0 => limit,
            _ => panic!(),
        };
        let live = timed != 0 && (seconds, nanos) <= (60, 0);
        let reference = if live { timed } else { 100 };
        let ratio = price as f64 / reference as f64;
        let pass = if side == 0 { ratio <= 1.25 } else { ratio >= 0.75 };
        let result = if pass { "allow" } else if price == limit { "limit" } else { "opp" };
        println!("{price} {result}");
    }
}
