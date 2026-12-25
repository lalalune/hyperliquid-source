use margin_rows::MarginAccount;
use risk::{
    am::*,
    margin_resolver::{CustomTables, Store},
    margin_user_state::MarginRequirement,
    position_summary::Position,
};
use std::num::{NonZeroU32, NonZeroU8};
fn main() {
    let store = Store {
        prefix: [0; 6],
        custom: CustomTables::Tree(Default::default()),
        unknown: 0,
        default_metadata: 0,
    };
    let mut seed = 0x448b800u64;
    let mut next = || {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        seed
    };
    let mut n = 0;
    for case in 0..2048 {
        let balance = next() as i64;
        let mut prices = [[0x55; 96]; 8];
        let oracle = Oracle {
            rows: prices
                .iter_mut()
                .map(|p| {
                    let px = (next() % 1000000) as i64;
                    p[32..40].copy_from_slice(&px.to_le_bytes());
                    Row {
                        w: [0; 4],
                        px,
                        z: [0; 7],
                    }
                })
                .collect(),
        };
        let mut rows = Vec::new();
        let mut pairs = Vec::new();
        for i in 0..case % 17 {
            let asset = i * 10000 + next() % 8;
            let mode = (next() >> 63) as u32;
            let leverage = NonZeroU32::new(((next() >> 32) as u32) % 500 + 1).unwrap();
            let offset = next() as i64;
            let size = next() as i64 >> 21;
            pairs.push((
                asset,
                Position {
                    mode,
                    leverage,
                    balance: offset,
                    size,
                    unknown: [0; 4],
                    table_id: 0,
                },
            ));
            let mut bytes = [0xff; 72];
            for (chunk, word) in bytes.chunks_exact_mut(8).zip([
                asset,
                u64::from(mode) + (u64::from(leverage.get()) << 32),
                offset as u64,
                size as u64,
            ]) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            rows.push(bytes);
        }
        let a = MarginAccount {
            balance,
            positions: &rows,
        };
        let got = a.initial_summary(&prices);
        for positions in [
            L1Map::Small(pairs.iter().copied().collect()),
            L1Map::Large(pairs.into_iter().collect()),
        ] {
            let state = UserState {
                positions,
                other: [0; 5],
                balance,
            };
            let r = cross_summary(
                &state,
                true,
                MarginRequirement::Initial,
                NonZeroU8::MIN,
                &oracle,
                &store,
            );
            assert_eq!(
                got,
                (r.account_value, r.margin_used, r.ntl, r.other),
                "case {case}"
            );
            n += 1;
        }
    }
    println!("{n} four-word comparisons agreed");
}
