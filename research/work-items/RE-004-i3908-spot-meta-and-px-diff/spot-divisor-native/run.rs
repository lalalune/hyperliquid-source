mod spot;
use std::io::{self, BufRead};

fn main() {
    std::panic::set_hook(Box::new(|p| {
        let loc = p.location().unwrap();
        println!("{} {}", loc.file(), loc.line());
    }));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut args = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let mut take = || args.next().unwrap();
        let m = metadata::fixture(take(), take(), take() as u8, take() as u8, take());
        let pair = take() as usize;
        let px = take();
        // The fixture owns all rows and never enters the raw probe path.
        if let Ok(value) = std::panic::catch_unwind(|| unsafe { spot::spot(&m, pair, px) }) {
            println!("{value}");
        }
    }
}
