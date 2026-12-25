use scale::convert::{SpotInfo, SpotMeta, TokenInfo};
use scale::spot_meta::spot_f64;
use std::panic::catch_unwind;

fn main() {
    let token = |sz, wei| TokenInfo {
        pad00: [0; 9],
        sz_decimals: sz,
        wei_decimals: wei,
        pad4a: [0; 270],
    };
    let mut meta = SpotMeta {
        spot_infos: vec![SpotInfo {
            tokens: [0, 1],
            rest: [0; 2],
        }],
        token_infos: vec![token(0, 37), token(19, 0)],
    };
    for exp in 0..=255u8 {
        meta.token_infos[1].wei_decimals = exp;
        for raw in [0, 1, (1u64 << 53) - 1, (1u64 << 53) + 1, u64::MAX] {
            println!("{}", spot_f64(raw, 0, &meta).to_bits());
        }
    }
    std::panic::set_hook(Box::new(|p| {
        let loc = p.location().unwrap();
        println!("{} {} {}", loc.file(), loc.line(), loc.column());
    }));
    assert!(catch_unwind(|| spot_f64(0, 1, &meta)).is_err());
    for pair in [[0, 2], [2, 1], [1, 0]] {
        meta.spot_infos[0].tokens = pair;
        meta.token_infos[0].wei_decimals = 18;
        assert!(catch_unwind(|| spot_f64(0, 0, &meta)).is_err());
    }
}
