mod spot;
use node115_assets::{meta::FixedTickIndex, *};
use std::io::{self, BufRead};

fn main() {
    std::panic::set_hook(Box::new(|p| {
        let loc = p.location().unwrap();
        println!("{} {}", loc.file(), loc.line());
    }));
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|v| v.parse::<u64>().unwrap());
        let mut take = || fields.next().unwrap();
        let seeds = [take(), take()];
        let size = take() as u8;
        let wei = take() as u8;
        let price = take();
        let diff = f64::from_bits(take());
        let advance = take() != 0;
        let rows = vec![[0, 1, 0], [0, 0, 0]];
        let buckets = (0..128).map(|_| take() as usize).collect::<Vec<_>>();
        let controls = fields.map(|x| u8::try_from(x).unwrap()).collect::<Vec<_>>();
        let table = FixedTickIndex {
            entries: &rows,
            buckets: &buckets,
            controls: &controls,
            seeds,
        };
        let meta = SpotMeta::new(
            vec![SpotPairMeta {
                base: Token(0),
                quote: Token(1),
            }],
            vec![
                SpotTokenMeta {
                    sz_decimals: size,
                    wei_decimals: wei
                };
                2
            ],
        );
        match meta.indexed_relative_price(SpotAsset(0), Px(price), diff, advance, &table) {
            Ok(v) => println!("{}", v.raw()),
            Err(MetaError::SpotDecimalUnderflow { .. }) => println!("underflow"),
            Err(MetaError::TickEntryOutOfBounds { index, len }) => println!("bounds {index} {len}"),
            other => panic!("{other:?}"),
        }
        metadata::with_table(seeds, rows, &buckets, &controls, size, wei, &|m| {
            for path in 0..2 {
                // Both call sites use the same live reverse bucket allocation.
                if let Ok(value) = std::panic::catch_unwind(|| unsafe {
                    if path == 0 {
                        apply_relative_diff_checked_326(m, 0, advance, price, diff)
                    } else {
                        apply_relative_diff_saturating_321(m, 0, advance, price, diff)
                    }
                }) {
                    println!("{value}");
                }
            }
        });
    }
}
