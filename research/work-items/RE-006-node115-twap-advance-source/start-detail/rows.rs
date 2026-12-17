// Compare decimal and time projections bit-for-bit with the static oracle.
use node115_twap_advance::{Moment, detail::*};
use std::io::{self, BufRead};

fn main() {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        let row = line.unwrap();
        let v: Vec<u64> = row.split_whitespace().map(|x| x.parse().unwrap()).collect();
        let market = Market {
            group: 1,
            assets: &[Asset {
                name: b"A",
                decimals: v[0] as u8,
            }],
        };
        let r = Request {
            asset: 10000,
            total: v[1],
            price: v[2],
            duration: f64::from_bits(v[3]),
            flags: [3, 2, 1],
            user: [4; 20],
            id: 8,
            due: Moment::new(1, 0, 0).unwrap(),
            time: [0; 3],
        };
        let d = describe(market, &r, 77, v[4], v[5]).unwrap();
        assert_eq!(
            [
                d.total.to_bits(),
                d.price.unwrap_or_default().to_bits(),
                d.minutes,
                d.filled.to_bits(),
                d.value.to_bits()
            ],
            v[6..],
            "{row}"
        );
        assert_eq!(d.price.is_some(), v[2] != 0);
        count += 1;
    }
    println!("{count} detail cases passed");
}
