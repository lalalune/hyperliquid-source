use node115_position_transition::merge::{Position, Saturation::*};

fn row(size: i64, value: u64, marker: u8) -> Position {
    Position {
        header: [marker; 16],
        size,
        adjustments: [0; 3],
        value,
        tail: [marker; 8],
    }
}

#[test]
fn target_layout_and_divide_before_multiply() {
    use std::mem::{offset_of, size_of};
    assert_eq!(size_of::<Position>(), 64);
    assert_eq!(offset_of!(Position, size), 16);
    assert_eq!(offset_of!(Position, adjustments), 24);
    assert_eq!(offset_of!(Position, value), 48);
    assert_eq!(offset_of!(Position, tail), 56);
    // At 0x448ba53/58 the quotient is 19 / 5 = 3. Multiplying
    // by the remaining 3 first would instead return 11.
    let mut dst = row(4, 13, 1);
    dst.merge(&row(-1, 6, 2), |_| panic!());
    assert_eq!(dst, row(3, 9, 1));
    let mut empty = row(0, 9, 1);
    empty.merge(&row(0, 7, 2), |_| panic!());
    assert_eq!(
        empty,
        Position {
            header: [2; 16],
            ..row(0, 0, 1)
        }
    );
}

#[test]
fn six_report_edges_in_target_order() {
    let mut dst = row(i64::MIN, u64::MAX, 1);
    dst.adjustments = [i64::MAX, i64::MIN, i64::MAX];
    let mut src = row(i64::MIN, 1, 2);
    src.adjustments = [1, -1, 1];
    let mut events = vec![];
    dst.merge(&src, |e| events.push(e));
    assert_eq!(
        events,
        [
            Value,
            GrossSize,
            Size,
            Adjustment(0),
            Adjustment(1),
            Adjustment(2)
        ]
    );
    assert_eq!(dst.adjustments, [i64::MAX, i64::MIN, i64::MAX]);
    assert_eq!((dst.size, dst.value), (i64::MIN, 0));
}

#[test]
fn wide_integer_boundary_grid() {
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
    for a in sizes {
        for b in sizes {
            for x in values {
                for y in values {
                    let mut dst = row(a, x, 1);
                    dst.adjustments = [a, b, 1];
                    let mut src = row(b, y, 2);
                    src.adjustments = [b, a, -1];
                    let mut events = vec![];
                    dst.merge(&src, |e| events.push(e));
                    let sum = i128::from(a) + i128::from(b);
                    let net = sum.clamp(i64::MIN.into(), i64::MAX.into());
                    let gross = i128::from(a).abs() + i128::from(b).abs();
                    let total = i128::from(x) + i128::from(y);
                    let cap = i128::from(u64::MAX);
                    let product = if gross == 0 {
                        0
                    } else {
                        total.min(cap) / gross.min(cap) * net.abs()
                    };
                    let expected = if product <= 0x7fff_ffff_ffff_fffe {
                        product as u64
                    } else {
                        0
                    };
                    assert_eq!(
                        dst,
                        Position {
                            header: [if a == 0 { 2 } else { 1 }; 16],
                            adjustments: [net as i64, net as i64, 0],
                            ..row(net as i64, expected, 1)
                        },
                        "{a} {b} {x} {y}"
                    );
                    assert_eq!(
                        events.len(),
                        usize::from(total > cap)
                            + usize::from(gross > cap)
                            + 3 * usize::from(net != sum)
                    );
                }
            }
        }
    }
}
