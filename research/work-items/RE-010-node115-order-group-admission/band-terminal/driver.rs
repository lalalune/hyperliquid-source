use node115_order_group_admission::conversion::*;
use node115_spot_price_band::EXEMPT_KEYS;
use std::io::{self, Read, Write};

fn main() {
    let mut bytes = vec![];
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for key in EXEMPT_KEYS {
        out.write_all(&key).unwrap();
    }
    let mut state = [0; 0x4e10];
    let mut marks = [[0; 96]; 8];
    for c in bytes.chunks_exact(93) {
        let row: &InputRow = c[..56].try_into().unwrap();
        let key = c[56..76].try_into().unwrap();
        marks[7][32..40].copy_from_slice(&c[76..84]);
        state[0x4d90..0x4d98].copy_from_slice(&c[84..92]);
        state[0x4d98] = c[92];
        let order = Converted::scale(row, 7, 6).unwrap();
        let destination = [0xb4; 112];
        let slot = after_lookup(
            row,
            {
                let mut lookup = [0xdf; 112];
                lookup[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
                lookup
            },
            destination,
        )
        .unwrap();
        let route = order.price_route(row, key, 1, &marks, destination).unwrap();
        let prices = order.validate_prices(
            row,
            key,
            route,
            PriceBuffers { slot, destination },
            |_, _, _, _| unreachable!(),
            |_, _, _| u64::MAX,
        );
        let image = order.finish_prices(row, &key, &state, &EXEMPT_KEYS, prices, destination);
        out.write_all(&image).unwrap();
    }
}
