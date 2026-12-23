#![forbid(unsafe_code)]
//! Input to Prices::add_samples on the successful 0x54d6a48 path.
//! Words model the observed offsets, not a recovered Rust owner type.

/// One 0x120-byte row. Only two words have assigned roles here.
pub type Row = [u64; 36];

/// 0x38d26a0. Missing book prices are discarded before appending the
/// fallback, which participates even when zero. At most three values
/// reach the median helper, so its large-slice sort is unreachable here.
fn sample_price(best: [u64; 2], fallback: u64) -> u64 {
    let mut values = [0; 3];
    let mut count = 0;
    for price in best {
        if price != 0 {
            values[count] = price;
            count += 1;
        }
    }
    values[count] = fallback;
    let prices = &mut values[..=count];
    prices.sort_unstable();
    let median = match prices.len() {
        1 => prices[0],
        2 => (prices[0] & prices[1]) + ((prices[0] ^ prices[1]) >> 1),
        _ => prices[1],
    };
    if median == 0 {
        fallback
    } else {
        median
    }
}

/// Build the batch before the intervening owner calls. The callback
/// supplies both result words from the book reader at 0x46df5c0.
pub fn samples(rows: &[Row], mut best: impl FnMut(&Row) -> [u64; 2]) -> Vec<(u64, u64)> {
    rows.iter()
        .map(|row| (row[0x110 / 8], sample_price(best(row), row[0x108 / 8])))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_skips_book_reader() {
        assert!(samples(&[], |_| unreachable!()).is_empty());
    }

    #[test]
    fn stride_order_duplicate_keys_and_zero_fallback() {
        let mut rows = [[0; 36]; 4];
        for (i, row) in rows.iter_mut().enumerate() {
            row[33] = [91, 0, 0, 12][i];
            row[34] = [7, 7, 12, 8][i];
            row[35] = i as u64;
        }
        let result = samples(&rows, |row| {
            [[0, 0], [0, 9], [8, 5], [6, 19]][row[35] as usize]
        });
        assert_eq!(result, [(7, 91), (7, 4), (12, 5), (8, 12)]);
    }

    #[test]
    fn unsigned_midpoints_and_all_presence_patterns() {
        let cases = [0, 1, 2, 1 << 63, u64::MAX - 1, u64::MAX];
        for a in cases {
            for b in cases {
                for c in cases {
                    let mean = |x: u64| ((u128::from(x) + u128::from(c)) / 2) as u64;
                    let expected = match (a, b) {
                        (0, 0) => c,
                        (0, x) | (x, 0) => mean(x),
                        _ => c.clamp(a.min(b), a.max(b)),
                    };
                    assert_eq!(sample_price([a, b], c), expected);
                }
            }
        }
    }
}

#[cfg(test)]
mod handoff {
    use super::*;
    use hl_avs_l1::{L1Map, PerpMeta, Prices, Time};

    #[test]
    fn batch_excludes_by_asset_after_sampling() {
        let mut prices = Prices {
            meta: PerpMeta {
                infos: vec![],
                pad18: [0; 7],
                pdi: 0,
            },
            pad58: [0; 60],
            averages: L1Map {
                items: vec![],
                w: [0; 5],
            },
            pad278: [0; 74],
            excluded: [7].into_iter().collect(),
        };
        let now = Time {
            date: 1.try_into().unwrap(),
            secs: 0,
            nanos: 0,
        };
        let mut row = [0; 36];
        row[34] = 7;
        prices.add_samples(&now, samples(&[row], |_| [1, 2]));
        assert!(prices.averages.items.is_empty());
        row[34] = 8;
        prices.add_samples(&now, samples(&[row], |_| [1, 2]));
        assert_eq!(prices.averages.items.len(), 1);
    }
}
