// Compiled against the real crate. Use repeated division and a wide product
// instead of checked_pow and a precomputed quotient cap.
use node115_bole_record_bound::{LookupError, Metadata};

fn main() {
    let cap: u128 = std::env::args().nth(1).unwrap().parse().unwrap();
    let mut pairs = [[0xff; 32]; 2];
    pairs[1][..8].copy_from_slice(&2u64.to_le_bytes());
    let mut tokens = [[0; 344]; 3];
    let mut counts = [0usize; 3];
    let mut cases = 0;
    for low in 0..=255u8 {
        for high in 0..=255u8 {
            tokens[2][72..74].copy_from_slice(&[low, high]);
            let rows = Metadata {
                pairs: &pairs,
                tokens: &tokens,
            };
            let delta = i16::from(high) - i16::from(low);
            if !(0..=19).contains(&delta) {
                counts[usize::from(delta >= 20)] += 1;
                for (amount, raw) in [(0, u64::MAX), (u64::MAX, 0)] {
                    assert_eq!(
                        rows.selected_bound(1, amount, raw),
                        Err(LookupError::DecimalScale)
                    );
                    cases += 1;
                }
                continue;
            }
            counts[2] += 1;
            let unit = (0..delta).fold(1u64, |x, _| x * 10);
            for amount in [unit - 1, unit, unit + 1, 0xffff_ffff, 1 << 32, u64::MAX] {
                let scaled = (0..delta).fold(amount, |x, _| x / 10);
                for raw in [0, 3, cap as u64, cap as u64 + 1, u64::MAX] {
                    let f = u128::from(raw.max(1));
                    let product = (u128::from(scaled) * f).min(cap);
                    let rounded = product - product % f;
                    let got = rows.selected_bound(1, amount, raw).unwrap();
                    assert_eq!(u128::from(got.factor.get()), f);
                    assert_eq!(u128::from(got.product), rounded);
                    assert_eq!(u128::from(got.capped), rounded / f);
                    cases += 1;
                }
            }
        }
    }
    println!(
        "underflow={} overflow={} valid={} comparisons={cases}",
        counts[0], counts[1], counts[2]
    );
}
