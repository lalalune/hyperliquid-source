use super::*;
use meta::PerpInfo;

// Independent model of the observed mode-2 contract for generated decimals.
// Divide only when reducing precision to avoid overflowing a u128.
pub(super) unsafe fn scaled(raw: &[u32; 4], kind: u32, digits: u8) -> Result<u64, L1Err> {
    assert_eq!(kind, 2);
    let [flags, hi, lo, mid] = *raw;
    let mantissa = (u128::from(hi) << 64) | (u128::from(mid) << 32) | u128::from(lo);
    let shift = i32::from(digits) - ((flags >> 16) & 255) as i32;
    let n = if shift >= 0 {
        mantissa * 10u128.pow(shift as u32)
    } else {
        let divisor = 10u128.pow(shift.unsigned_abs());
        let (value, twice) = (mantissa / divisor, 2 * (mantissa % divisor));
        value + u128::from(twice > divisor || (twice == divisor && value % 2 == 1))
    };
    if (flags >> 31 != 0 && n != 0) || n > 0x7fff_ffff_ffff_fffe {
        Err(L1Err::BadPx)
    } else {
        Ok(n as u64)
    }
}

fn market(sizes: impl Iterator<Item = u8>) -> PerpMeta {
    PerpMeta {
        infos: sizes
            .map(|sz_decimals| PerpInfo {
                name: String::new(),
                word18: 0,
                byte1c: 0,
                sz_decimals,
                pad1e: [0; 2],
            })
            .collect(),
        pad18: [0; 7],
        pdi: 3,
    }
}

#[test]
fn saved_w5() {
    // Sizes are the first 40 LCG draws for each case in amount_wrappers_115.py.
    let mut count = 0;
    for row in include_str!("../l1-shared-amount-wrappers-115/wrapper-samples.tsv")
        .lines()
        .filter(|s| s.starts_with("w5\t"))
    {
        let cols: Vec<_> = row.split('\t').collect();
        let case: u64 = cols[1].parse().unwrap();
        let mut seed = 5000 + (case - 1) * 7919;
        let m = market((0..40).map(|_| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((seed >> 17) % 9) as u8
        }));
        let words: Vec<_> = cols[2]
            .split(':')
            .map(|s| u32::from_str_radix(s, 16).unwrap())
            .collect();
        let asset = cols[3].strip_prefix("asset=").unwrap().parse().unwrap();
        let q = Quote {
            meta: &m,
            decimal: [words[0], words[1], words[3], words[2]],
        };
        let result = std::panic::catch_unwind(|| apply(&q, asset));
        match cols[4] {
            "panic" => assert!(result.is_err()),
            "0xad" => assert!(matches!(result, Ok(Err(L1Err::BadPxText)))),
            "0x1a2" => {
                let (id, n) = result.unwrap().unwrap();
                assert_eq!(id, asset);
                assert_eq!(n.get().to_string(), cols[5]);
            }
            _ => panic!("unrecognized row {case}"),
        }
        count += 1;
    }
    assert_eq!(count, 150);
}

#[test]
fn precision_and_ties() {
    let m = market([0, 6].into_iter());
    for (asset, scale, mantissa, expected) in [
        (30000, 0, 1, 1_000_000),
        (30001, 1, 25, 2),
        (30001, 1, 35, 4),
    ] {
        let q = Quote {
            meta: &m,
            decimal: [scale << 16, 0, mantissa, 0],
        };
        let (id, n) = apply(&q, asset).unwrap();
        assert_eq!((id, n.get()), (asset, expected));
    }
}

#[test]
fn rejected_prices() {
    let m = market([6].into_iter());
    for decimal in [
        [1 << 16, 0, 5, 0],
        [0x80000000, 0, 1, 0],
        [0, 0, u32::MAX, 0x7fffffff],
        [0, 1, 0, 0],
    ] {
        assert!(matches!(
            apply(&Quote { meta: &m, decimal }, 30000),
            Err(L1Err::BadPxText)
        ));
    }
    let q = Quote {
        meta: &m,
        decimal: [0, 0, u32::MAX - 1, 0x7fffffff],
    };
    assert_eq!(apply(&q, 30000).unwrap().1.get(), i64::MAX as u64 - 1);
}

#[test]
fn invalid_market() {
    let m = market([7, 0].into_iter());
    for asset in [30000, 30002, 40001, usize::MAX] {
        assert!(
            std::panic::catch_unwind(|| apply(
                &Quote {
                    meta: &m,
                    decimal: [0, 0, 1, 0]
                },
                asset
            ))
            .is_err()
        );
    }
}
