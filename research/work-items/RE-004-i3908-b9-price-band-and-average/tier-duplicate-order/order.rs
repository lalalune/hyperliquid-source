// SPDX-License-Identifier: MIT
#[test]
fn duplicate_order() {
    // The two swap paths preserve the last payload at each sorted key.
    for count in [0usize, 1, 2, 19, 20, 21, 63, 64, 65, 66, 257] {
        for copies in [1, 2, 4] {
            let mut input = Vec::with_capacity(4 * count + 1);
            let key = |i: usize| match i {
                0 => 0,
                1 => u64::MAX,
                _ => (1 << 63) + i as u64,
            };
            for pass in 0..copies {
                for j in 0..count {
                    let i = (count - 1 - j + pass) % count;
                    let tag = (pass * 1000 + i) as u64;
                    input.push((
                        key(i),
                        Row {
                            upper: (pass % 2 == 1).then_some(!tag),
                            deduction: tag,
                            leverage: NonZeroU8::new((tag % 255 + 1) as u8).unwrap(),
                        },
                    ));
                }
            }
            let rows: Vec<_> = match convert(input) {
                Table::Small(d) => {
                    assert!(count <= 64);
                    d.into()
                }
                Table::Large(m) => {
                    assert!(count > 64);
                    m.into_iter().collect()
                }
            };
            assert_eq!(rows.len(), count);
            for (pos, (k, r)) in rows.iter().enumerate() {
                let i = if pos == 0 {
                    0
                } else if pos + 1 == count {
                    1
                } else {
                    pos + 1
                };
                assert_eq!(*k, key(i));
                let tag = ((copies - 1) * 1000 + i) as u64;
                assert_eq!(r.upper, (copies > 1).then_some(!tag));
                assert_eq!(r.deduction, tag);
                assert_eq!(r.leverage.get() as u64, tag % 255 + 1);
            }
            println!(
                "input {} retained {} tree {}",
                count * copies,
                count,
                count > 64
            );
        }
    }
}
