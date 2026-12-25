// SPDX-License-Identifier: MIT
#![allow(dead_code)]
use node115_base::time::Sample;
use std::num::NonZeroU64;

#[repr(C)]
pub struct Entry {
    pub px: Option<NonZeroU64>,
    pad0: u64,
    pub time: Sample,
    pad1: [u8; 0x60 - 0x1c],
}

#[repr(C)]
pub struct DexMeta {
    pad0: [u8; 0x50],
    pub dex_idx: usize,
}

#[repr(C)]
pub struct Prices {
    pad0: [u8; 0x148],
    pub entries: Vec<Entry>,
}

impl Prices {
    #[inline]
    fn fresh_px(&self, idx: usize, now: Sample) -> Option<NonZeroU64> {
        let e = self.entries.get(idx)?;
        if now <= e.time + 20.0 {
            e.px
        } else {
            None
        }
    }
}

#[inline(never)]
pub fn collect_fresh_pxs(
    dex: &DexMeta,
    start: usize,
    end: usize,
    prices: &Prices,
    now: &Sample,
) -> Vec<(usize, Option<NonZeroU64>)> {
    (start..end)
        .map(|i| dex.dex_idx * 10_000 + i)
        .map(|asset| (asset, prices.fresh_px(asset % 10_000, *now)))
        .collect()
}

#[unsafe(no_mangle)]
pub fn keep(
    dex: &DexMeta,
    start: usize,
    end: usize,
    prices: &Prices,
    now: &Sample,
) -> Vec<(usize, Option<NonZeroU64>)> {
    std::hint::black_box(collect_fresh_pxs(dex, start, end, prices, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_base::time::NaiveDateTime;

    fn mk_entry(px: Option<u64>, dt: NaiveDateTime) -> Entry {
        Entry {
            px: px.and_then(NonZeroU64::new),
            pad0: 0,
            time: Sample(dt),
            pad1: [0; 0x60 - 0x1c],
        }
    }

    #[test]
    fn layout_invariants() {
        assert_eq!(size_of::<Entry>(), 0x60);
        assert_eq!(std::mem::offset_of!(Entry, time), 0x10);
        assert_eq!(std::mem::offset_of!(DexMeta, dex_idx), 0x50);
        assert_eq!(std::mem::offset_of!(Prices, entries), 0x148);
    }

    #[test]
    fn freshness_boundary_and_saturation() {
        let base = NaiveDateTime::parse_from_str("2025-01-01 00:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
        let at_20 = NaiveDateTime::parse_from_str("2025-01-01 00:00:20", "%Y-%m-%d %H:%M:%S").unwrap();
        let at_21 = NaiveDateTime::parse_from_str("2025-01-01 00:00:21", "%Y-%m-%d %H:%M:%S").unwrap();
        let dex = DexMeta { pad0: [0; 0x50], dex_idx: 2 };
        let prices = Prices {
            pad0: [0; 0x148],
            entries: vec![
                mk_entry(Some(100), base),
                mk_entry(Some(200), NaiveDateTime::MAX),
            ],
        };
        // Exact 20.0s boundary is fresh (<=)
        let r1 = collect_fresh_pxs(&dex, 0, 3, &prices, &Sample(at_20));
        assert_eq!(r1, vec![(20_000, NonZeroU64::new(100)), (20_001, NonZeroU64::new(200)), (20_002, None)]);
        // 21s is stale for entry 0, still fresh for MAX-saturated entry 1
        let r2 = collect_fresh_pxs(&dex, 0, 2, &prices, &Sample(at_21));
        assert_eq!(r2, vec![(20_000, None), (20_001, NonZeroU64::new(200))]);
    }
}
