// SPDX-License-Identifier: MIT
use ntl_share_l1::{collect_ranges, Ctx, Item, Ntl, Row, ShareEntry};
use std::mem::{offset_of, size_of};

fn entry(asset: u64, a: u64, sz: i64) -> ShareEntry {
    ShareEntry {
        asset,
        item: Item { a, b: 0, sz },
        tail: [0; 40],
    }
}

#[test]
fn two_ranges_filter_before_index_and_retain_duplicates() {
    assert_eq!(size_of::<ShareEntry>(), 0x48);
    assert_eq!(offset_of!(ShareEntry, item), 8);
    assert_eq!(offset_of!(Item, a), 0);
    assert_eq!(offset_of!(Item, sz), 16);
    let rows = vec![Row {
        w: [0; 4],
        px: 2,
        z: [0; 7],
    }];
    let mut acc = Ntl(100);
    let mut ctx = Ctx {
        rows: &rows,
        total: &4,
        other: &0,
        scale: &8,
        acc: &mut acc,
    };
    // Asset 1 would fail the bounds check on either side of the first hit.
    let entries = [
        entry(1, 0, 0),
        entry(1, 1 << 31, -1),
        entry(10000, 1 << 32, -3),
        entry(1, 0, 0),
        entry(1, 1, 1),
        entry(0, 0, 2),
        entry(10000, 0, 1),
        entry(0, 0, -1),
        entry(0, 0, 3),
    ];
    for split in 0..=entries.len() {
        ctx.acc.0 = 100;
        let (first, second) = entries.split_at(split);
        let out = collect_ranges(&mut ctx, first, second);
        let words: Vec<_> = out.iter().map(|&(a, s, d, n)| (a, s, d.0, n.0)).collect();
        assert_eq!(
            words,
            [
                (10000, -3, 18, -6),
                (0, 2, 4, 4),
                (10000, 1, 2, 2),
                (0, -1, 6, -2),
                (0, 3, 6, 6),
            ]
        );
        assert_eq!(ctx.acc.0, 60);
    }
    assert!(collect_ranges(&mut ctx, &entries[..2], &[]).is_empty());
    ctx.total = &0;
    assert!(collect_ranges(&mut ctx, &[], &entries).is_empty());
    assert_eq!(ctx.acc.0, 60);
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn admitted_high_size_bit_reaches_oracle_even_with_zero_total() {
    let mut acc = Ntl(0);
    let rows = Vec::new();
    let mut ctx = Ctx {
        rows: &rows,
        total: &0,
        other: &0,
        scale: &8,
        acc: &mut acc,
    };
    collect_ranges(&mut ctx, &[], &[entry(0, 0, 1 << 32)]);
}
