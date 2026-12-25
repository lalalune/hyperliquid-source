#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::{ScaledRow, scale_row};

fn main() {
    let mut count = 0;
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let mut meta = [0xa5; 344];
        meta[300] = next() as u8;
        meta[321] = next() as u8;
        let limbs = (next() == 1).then(|| std::array::from_fn(|_| next()));
        let factor = f64::from_bits(next());
        let forwarded = next();
        let flag = next() as u8;
        let expected = (next() == 1).then(|| ScaledRow {
            amount: next(),
            forwarded,
            adjusted: next(),
            flag,
        });
        assert_eq!(
            scale_row(&meta, limbs, factor, forwarded, flag),
            expected,
            "{line}"
        );
        count += 1;
    }
    println!("matched {count} rows");
}
