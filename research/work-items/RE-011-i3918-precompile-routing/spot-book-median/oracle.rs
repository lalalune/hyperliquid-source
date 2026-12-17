use evm::precompiles::SpotBook;
use std::io::BufRead;
fn main() {
    let mut count = 0;
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut level = || fields.next().unwrap().parse::<i64>().unwrap();
        let first_levels = [level(), level()];
        let last_price = fields.next().unwrap().parse().unwrap();
        let expected: u64 = fields.next().unwrap().parse().unwrap();
        assert_eq!(
            SpotBook {
                first_levels,
                last_price
            }
            .fallback_price(),
            expected,
            "{line}"
        );
        count += 1;
    }
    println!("matched {count} book cases");
    assert_eq!(count, 32768);
}
