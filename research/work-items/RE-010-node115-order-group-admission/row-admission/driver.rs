use node115_order_group_admission::conversion::*;
use node115_spot_price_band::EXEMPT_KEYS;
use std::io::{self, Read, Write};
fn main() {
    let mut bytes = vec![];
    io::stdin().read_to_end(&mut bytes).unwrap();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut state = [0; 0x4e10];
    let mut marks = [[0; 96]; 8];
    state[0x4d90..0x4d98].copy_from_slice(&0.5f64.to_le_bytes());
    marks[7][32..40].copy_from_slice(&12_345_678u64.to_le_bytes());
    let users = Default::default();
    for c in bytes.chunks_exact(66) {
        let row = &c[..56].try_into().unwrap();
        let halted = if c[56] == 1 {
            [7].into_iter().collect()
        } else {
            Default::default()
        };
        state[0x4d98] = c[57];
        let market = Market {
            halted: &halted,
            users: &users,
            limit: 1,
            account_word: 1 << 63,
            mode: 0,
            default_enabled: 0,
        };
        let context = Admission {
            market,
            asset: 7,
            decimals: 6,
            dex_count: 1,
            marks: &marks,
            state: &state,
            exempt: &EXEMPT_KEYS,
        };
        let mut calls = 0;
        let image = context
            .convert_row(
                row,
                &[3; 20],
                PriceBuffers {
                    slot: [0xdf; 112],
                    destination: [0xb4; 112],
                },
                &[0; 24],
                |_, _| unreachable!(),
                |tag, asset, weight| {
                    assert_eq!((tag[0], asset), (1, 7));
                    calls = weight as u8;
                    u64::from_le_bytes(c[58..].try_into().unwrap())
                },
            )
            .unwrap();
        out.write_all(&image).unwrap();
        out.write_all(&[calls]).unwrap();
    }
}
