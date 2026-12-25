// SPDX-License-Identifier: MIT
use super::*;
use model::Saturation;
use node115_overflow_event::overflow_event::{Site, last_site, reset};
use std::mem::{offset_of, size_of};

fn row(size: i64, value: u64, tag: u8) -> Position {
    Position {
        header: [tag; 16],
        size,
        adjustments: [0; 3],
        value,
        tail: [tag; 8],
    }
}

#[test]
fn layout_and_repeated_merges() {
    assert_eq!(size_of::<Position>(), 64);
    assert_eq!(offset_of!(Position, size), 16);
    assert_eq!(offset_of!(Position, adjustments), 24);
    assert_eq!(offset_of!(Position, value), 48);
    assert_eq!(offset_of!(Position, tail), 56);
    // The first merge closes the position. The next row supplies its header.
    // The third divides 18 by 5 before multiplying by the residual size 3.
    let mut dst = row(1, 7, 1);
    combine(
        &mut dst,
        usize::MAX,
        &[(7, row(-1, 10, 2)), (8, row(4, 13, 3)), (9, row(-1, 6, 4))],
    );
    // 13 / 4 * 4 quantizes to 12. The third quotient is (12+6) / 5.
    assert_eq!(
        dst,
        Position {
            header: [3; 16],
            ..row(3, 9, 1)
        }
    );
    merge(&mut dst, 0, &row(-3, 0, 5), 0);
    assert_eq!(
        dst,
        Position {
            header: [3; 16],
            ..row(0, 0, 1)
        }
    );
}

#[test]
fn denominator_and_product_guards() {
    assert_eq!(revalue(19, 5, 3), 9);
    assert_eq!(revalue(u64::MAX, 0, 0), 0);
    assert_eq!(revalue(6, 7, 7), 0);
    assert_eq!(revalue(7, 7, -7), 7);
    let limit = i64::MAX as u64 - 1;
    assert_eq!(revalue(limit, 1, 1), limit);
    assert_eq!(revalue(limit + 1, 1, 1), 0);
    // Deliberately violate |net| <= gross to isolate the MUL overflow guard.
    assert_eq!(revalue((1 << 63) + 2, 1, 2), 0);
}

#[test]
fn differential_grid_and_last_event() {
    let sizes = [i64::MIN, -4294967296, -3, -1, 0, 1, 3, 4294967296, i64::MAX];
    let values = [
        0,
        1,
        7,
        u32::MAX as u64,
        1 << 32,
        (1 << 63) - 2,
        (1 << 63) - 1,
        1 << 63,
        u64::MAX,
    ];
    let mut checked = 0;
    for a in sizes {
        for b in sizes {
            for x in values {
                for y in values {
                    let mut dst = row(a, x, 1);
                    let mut src = row(b, y, 2);
                    dst.adjustments = [a, b, 1];
                    src.adjustments = [b, a, -1];
                    let mut expected = dst;
                    let mut last = None;
                    expected.merge(&src, |event| last = Some(event));
                    reset();
                    merge(&mut dst, 0, &src, u32::MAX);
                    assert_eq!(dst, expected, "{a} {b} {x} {y}");
                    let expected_site = last.map(|event| {
                        let (file, line) = match event {
                            Saturation::Value => ("l1/src/qtys/impl_ntl.rs", 26),
                            Saturation::GrossSize => ("l1/src/qtys/impl_sz.rs", 9),
                            Saturation::Size => ("l1/src/qtys/mod.rs", 832),
                            Saturation::Adjustment(_) => ("l1/src/qtys/mod.rs", 834),
                        };
                        Site { file, line }
                    });
                    assert_eq!(last_site(Kind::K0), expected_site);
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 6561);
    // Use non-overflowing adjustments to observe the net-size diagnostic.
    reset();
    let mut dst = row(i64::MIN, u64::MAX, 0);
    merge(&mut dst, 3, &row(i64::MIN, 1, 2), 1);
    assert_eq!(
        last_site(Kind::K0),
        Some(Site {
            file: "l1/src/qtys/mod.rs",
            line: 832
        })
    );
    assert_eq!((dst.size, dst.value), (i64::MIN, 0));
}
