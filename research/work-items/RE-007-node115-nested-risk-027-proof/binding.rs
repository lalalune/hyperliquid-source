// MIT. Offline projection, with the control pointer normalized to table[8 * buckets].
#[path = "../../../src/node115-u64-key-hash/lib.rs"]
mod hash;
#[path = "../../../src/node115-risk-mark-collect/px/src/pricing.rs"]
mod pricing;
use pricing::{Adjustment, Pricing};

struct Overrides<'a> {
    entries: &'a [[u64; 3]],
    table: &'a [u8],
    mask: usize,
    seeds: [u64; 2],
    default: u64,
}

impl Overrides<'_> {
    fn threshold(&self, asset: u64) -> Result<u64, &'static str> {
        match self.entries {
            [] => return Ok(self.default),
            [[_, key, value]] => return Ok(if asset == *key { *value } else { self.default }),
            _ => {}
        }
        let buckets = self.mask.checked_add(1).ok_or("mask")?;
        if !buckets.is_power_of_two() {
            return Err("mask");
        }
        let base = buckets.checked_mul(8).ok_or("table")?;
        let ctrl = self.table.get(base..).ok_or("table")?;
        let h = hash::fresh_hash(self.seeds[0], self.seeds[1], asset);
        let tag = (h >> 57) as u8;
        let mut pos = h as usize & self.mask;
        // Bound malformed input. Triangular strides visit every group on power-of-two tables.
        for group in 1..=buckets.div_ceil(16) {
            let lanes = ctrl.get(pos..pos + 16).ok_or("controls")?;
            for (lane, &byte) in lanes.iter().enumerate() {
                if byte != tag {
                    continue;
                }
                let start = base - 8 * (((pos + lane) & self.mask) + 1);
                let index = u64::from_le_bytes(self.table[start..start + 8].try_into().unwrap());
                let row = self.entries.get(index as usize).ok_or("index")?;
                if row[1] == asset {
                    return Ok(row[2]);
                }
            }
            if lanes.contains(&255) {
                return Ok(self.default);
            }
            pos = pos.checked_add(group * 16).ok_or("stride")? & self.mask;
        }
        Err("no terminator")
    }

    fn price(
        &self,
        p: &Pricing<'_>,
        asset: u64,
        oracle: u64,
        mut walk: impl FnMut(usize, u64) -> u64,
    ) -> Result<Option<Adjustment>, &'static str> {
        let mut error = None;
        let result = p.adjustment(asset, oracle, || match self.threshold(asset) {
            Ok(n) => (walk(0xa8, n), walk(0xc8, n)),
            Err(e) => {
                error = Some(e);
                (0, 0)
            }
        });
        error.map_or(Ok(result), Err)
    }
}

#[test]
fn physical_to_pricing() {
    // RE-014 target-smoke.tsv, (1,2,2) -> start 25, tag 21.
    assert_eq!(hash::fresh_hash(1, 2, 2), 3060169812308438745);
    let mut table = [255u8; 256 + 48];
    table[256 + 25] = 21;
    table[48..56].copy_from_slice(&0u64.to_le_bytes());
    table[256 + 32] = 21; // mirrored slot zero
    table[256] = 21;
    table[248..256].copy_from_slice(&1u64.to_le_bytes());
    let rows = [[0, 10002, 77], [0, 2, 125]];
    let view = |bytes| Overrides {
        entries: &rows,
        table: bytes,
        mask: 31,
        seeds: [1, 2],
        default: 99,
    };
    let p = Pricing {
        group: 0,
        decimals: &[6; 3],
        directional: false,
        attenuated: &Default::default(),
    };
    let mut calls = vec![];
    let result = view(&table)
        .price(&p, 2, 100, |side, n| {
            calls.push((side, n));
            if side == 0xa8 {
                n - 5
            } else {
                n + 5
            }
        })
        .unwrap()
        .unwrap();
    assert_eq!(calls, [(0xa8, 125), (0xc8, 125)]);
    assert_eq!(result.fraction, 0.25);
    let mut bad = table;
    bad[48..56].copy_from_slice(&2u64.to_le_bytes());
    assert_eq!(
        view(&bad)
            .price(&p, 2, 100, |_, _| unreachable!())
            .unwrap_err(),
        "index"
    );
    assert!(view(&bad)
        .price(&p, 2, 0, |_, _| unreachable!())
        .unwrap()
        .is_none());
    let mut next = [254u8; 304];
    next[256 + 9] = 21;
    next[176..184].copy_from_slice(&1u64.to_le_bytes());
    assert_eq!(view(&next).threshold(2), Ok(125));
    let mut miss = next;
    miss[256 + 25] = 255;
    assert_eq!(view(&miss).threshold(2), Ok(99));
    let zero = Overrides {
        entries: &[[0, 2, 0]],
        ..view(&[])
    };
    assert_eq!(zero.threshold(2), Ok(0));
    assert_eq!(zero.threshold(10002), Ok(99));
    assert_eq!(
        Overrides {
            entries: &[],
            ..zero
        }
        .threshold(2),
        Ok(99)
    );
}
