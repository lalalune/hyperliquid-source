use node115_assets::*;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let mode = fields.next().unwrap();
        let decimals: u8 = fields.next().unwrap().parse().unwrap();
        let price = Px(fields.next().unwrap().parse().unwrap());
        let diff = f64::from_bits(fields.next().unwrap().parse().unwrap());
        let advance = fields.next().unwrap() == "1";
        let (scale, result) = if mode == "perp" {
            let meta = PerpMeta::new(
                Pdi(3),
                vec![PerpAssetMeta {
                    name: String::new(),
                    sz_decimals: 6 - decimals,
                    max_leverage: 1,
                }],
            );
            let id = PerpAsset(30_000);
            (
                meta.price_divisor(id, price),
                meta.relative_price(id, price, diff, advance),
            )
        } else {
            let meta = SpotMeta::new(
                vec![SpotPairMeta {
                    base: Token(1),
                    quote: Token(0),
                }],
                vec![
                    SpotTokenMeta {
                        sz_decimals: 0,
                        wei_decimals: decimals,
                    },
                    SpotTokenMeta {
                        sz_decimals: 0,
                        wei_decimals: 0,
                    },
                ],
            );
            let hit = |t| mode == "fixed" && t == Token(1);
            let id = SpotAsset(0);
            (
                meta.price_divisor(id, price, hit),
                meta.relative_price(id, price, diff, advance, hit),
            )
        };
        println!("{} {}", scale.unwrap(), result.unwrap().raw());
    }
}
