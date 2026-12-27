#![forbid(unsafe_code)]

use l1::{keep_pow10, PerpAssetInfo, PerpMeta, Side};
use risk::{closed_pnl_and_dir, FillClosedPnlArgs};
use std::hint::black_box;

fn main() {
    keep_pow10();
    let meta = PerpMeta {
        universe: vec![PerpAssetInfo {
            _head: [0; 3],
            _pad0: 0,
            _pad1: 0,
            sz_decimals: 2,
            _pad2: 0,
            _pad3: 0,
        }],
        _other: [0; 7],
        pdi: 0,
    };
    let args = black_box(FillClosedPnlArgs {
        start_entry_ntl: Some(1_000_000),
        meta: &meta,
        asset: 0,
        px: 50_000,
        sz: 100,
        start_pos: 500,
        user: [0u8; 20],
        side: Side::Ask,
    });
    black_box(closed_pnl_and_dir(args));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    fn sample_meta() -> PerpMeta {
        PerpMeta {
            universe: vec![PerpAssetInfo {
                _head: [0; 3],
                _pad0: 0,
                _pad1: 0,
                sz_decimals: 2,
                _pad2: 0,
                _pad3: 0,
            }],
            _other: [0; 7],
            pdi: 0,
        }
    }

    #[test]
    fn layouts_and_all_six_directions() {
        assert_eq!(size_of::<PerpAssetInfo>(), 0x20);
        assert_eq!(size_of::<FillClosedPnlArgs<'_>>(), 0x50);
        let meta = sample_meta();

        // Open Long (0 -> +100)
        let (pnl, dir) = closed_pnl_and_dir(FillClosedPnlArgs {
            start_entry_ntl: None,
            meta: &meta,
            asset: 0,
            px: 100_0000,
            sz: 100,
            start_pos: 0,
            user: [0u8; 20],
            side: Side::Bid,
        });
        assert_eq!(dir, "Open Long");
        assert_eq!(pnl, 0.0);

        // Open Short (0 -> -100)
        let (pnl, dir) = closed_pnl_and_dir(FillClosedPnlArgs {
            start_entry_ntl: None,
            meta: &meta,
            asset: 0,
            px: 100_0000,
            sz: 100,
            start_pos: 0,
            user: [0u8; 20],
            side: Side::Ask,
        });
        assert_eq!(dir, "Open Short");
        assert_eq!(pnl, 0.0);

        // Close Long (+100 -> 0, entry_px=100, fill_px=110, sz=1.00 => +10.0)
        let (pnl, dir) = closed_pnl_and_dir(FillClosedPnlArgs {
            start_entry_ntl: Some(100_0000 * 100),
            meta: &meta,
            asset: 0,
            px: 110_0000,
            sz: 100,
            start_pos: 100,
            user: [0u8; 20],
            side: Side::Ask,
        });
        assert_eq!(dir, "Close Long");
        assert!((pnl - 10.0).abs() < 1e-9);

        // Close Short (-100 -> 0, entry_px=100, fill_px=90, sz=1.00 => +10.0)
        let (pnl, dir) = closed_pnl_and_dir(FillClosedPnlArgs {
            start_entry_ntl: Some(100_0000 * 100),
            meta: &meta,
            asset: 0,
            px: 90_0000,
            sz: 100,
            start_pos: -100,
            user: [0u8; 20],
            side: Side::Bid,
        });
        assert_eq!(dir, "Close Short");
        assert!((pnl - 10.0).abs() < 1e-9);

        // Long > Short (+100 -> -50, closes 1.00 long at 105 vs 100 => +5.0)
        let (pnl, dir) = closed_pnl_and_dir(FillClosedPnlArgs {
            start_entry_ntl: Some(100_0000 * 100),
            meta: &meta,
            asset: 0,
            px: 105_0000,
            sz: 150,
            start_pos: 100,
            user: [0u8; 20],
            side: Side::Ask,
        });
        assert_eq!(dir, "Long > Short");
        assert!((pnl - 5.0).abs() < 1e-9);

        // Short > Long (-100 -> +50, closes 1.00 short at 95 vs 100 => +5.0)
        let (pnl, dir) = closed_pnl_and_dir(FillClosedPnlArgs {
            start_entry_ntl: Some(100_0000 * 100),
            meta: &meta,
            asset: 0,
            px: 95_0000,
            sz: 150,
            start_pos: -100,
            user: [0u8; 20],
            side: Side::Bid,
        });
        assert_eq!(dir, "Short > Long");
        assert!((pnl - 5.0).abs() < 1e-9);
    }
}
