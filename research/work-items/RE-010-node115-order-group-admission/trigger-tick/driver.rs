use node115_order_group_admission::conversion::*;
use std::io::{self, Read, Write};
fn main() {
    let mut input = vec![];
    io::stdin().read_to_end(&mut input).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for c in input.chunks_exact(27) {
        let mut row = [0; 56];
        row[..8].copy_from_slice(&c[..8]);
        row[16..24].copy_from_slice(&c[8..16]);
        row[24..32].copy_from_slice(&10u64.pow(8 - u32::from(c[24])).to_le_bytes());
        row[8] = c[25];
        row[53] = c[26];
        let order = Converted::scale(&row, 0, c[24]).unwrap();
        let destination = [0xaa; 112];
        let route = order
            .price_route(&row, [3; 20], 1, &[[0; 96]], destination)
            .unwrap();
        let result = order.validate_market_prices(
            &row,
            [3; 20],
            route,
            PriceBuffers {
                slot: [0xbb; 112],
                destination,
            },
            |tag, a, w| {
                assert_eq!((tag[0], a, w), (1, 0, 10));
                u64::from_le_bytes(c[16..24].try_into().unwrap())
            },
        );
        let image = match result {
            Ok((reference, slot)) => {
                assert_eq!(reference, order.trigger_price);
                slot
            }
            Err(image) => image,
        };
        out.write_all(&image).unwrap();
    }
}
