use node115_order_group_admission::conversion::*;
use std::io::{self, Read, Write};
fn main() {
    let mut bytes = vec![];
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut marks = vec![[0; 96]; 10000];
    for c in bytes.chunks_exact(60) {
        let word = |i| u64::from_le_bytes(c[i..i + 8].try_into().unwrap());
        let order = Converted {
            asset: word(0),
            price: word(8),
            trigger_price: word(16),
            lots: word(24),
            size_step: 10u64.pow(8 - u32::from(c[56])),
        };
        let mut row = [0; 56];
        row[8] = c[57];
        row[9] = c[58];
        row[53] = c[59];
        row[24..32].copy_from_slice(&(order.lots * order.size_step).to_le_bytes());
        marks[(order.asset % 10000) as usize][32..40].copy_from_slice(&c[32..40]);
        let user = [3; 20];
        let destination = [0x65; 112];
        let route = order
            .price_route(&row, user, u64::MAX, &marks, destination)
            .unwrap();
        let mut adj = [0; 25];
        let mut called = 0;
        let result = order.validate_prices(
            &row,
            user,
            route,
            PriceBuffers {
                slot: [0x47; 112],
                destination,
            },
            |asset, side, price, fraction| {
                adj[..8].copy_from_slice(&asset.to_le_bytes());
                adj[8] = side;
                adj[9..17].copy_from_slice(&price.to_le_bytes());
                adj[17..].copy_from_slice(&fraction.to_le_bytes());
                word(40)
            },
            |tagged, asset, w| {
                assert_eq!(
                    (tagged[0], &tagged[1..], asset, w),
                    (1, &user[..], order.asset, 10)
                );
                called = 1;
                word(48)
            },
        );
        out.write_all(&adj).unwrap();
        out.write_all(&[called, u8::from(result.is_ok())]).unwrap();
        let (reference, image) = result.unwrap_or_else(|image| (0, image));
        out.write_all(&reference.to_le_bytes()).unwrap();
        out.write_all(&image).unwrap();
    }
}
