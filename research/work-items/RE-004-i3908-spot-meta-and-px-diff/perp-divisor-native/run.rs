mod perp;
use perp::{Perp, perp};
use std::io::{self, BufRead};

fn main() {
    std::panic::set_hook(Box::new(|info| {
        println!("panic {}", info.location().unwrap().line())
    }));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut take = || fields.next().unwrap();
        let meta = Perp::fixture(take() as usize, take() as usize, take() as u8);
        let asset = take() as usize;
        let px = take();
        if let Ok(value) = std::panic::catch_unwind(|| perp(&meta, asset, px).get()) {
            println!("{value}");
        }
    }
}
