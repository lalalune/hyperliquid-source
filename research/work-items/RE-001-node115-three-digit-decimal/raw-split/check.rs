use decimal::LiteralBuffer;
fn main() {
    let [table, shift, bits, mask, refs, reset]: [u64; 6] = std::env::args()
        .skip(1)
        .map(|a| u64::from_str_radix(&a, 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    println!("table={table:x} shifts={shift},{bits} mask={mask} initial={refs} reset={reset}");
    let mut count = 0;
    for owner in (1..512).step_by(2).chain([0x1000, u64::MAX]) {
        for cursor in 0..=4 {
            for prefix in 0..=5 {
                for payload in 0..=10 {
                    let mut b = LiteralBuffer {
                        data: 0x2000,
                        length: 12,
                        capacity: 31,
                        owner,
                        references: 9,
                        cursor,
                    };
                    let before = b;
                    let r = b.split_raw(prefix, payload, 0x4000);
                    let pos = cursor + prefix;
                    if pos > 12 || payload > 12 - pos {
                        assert!(r.is_none());
                        assert_eq!(b, before);
                    } else {
                        let r = r.unwrap();
                        let mut head = [before.data, before.length, before.capacity, owner];
                        let mut n = 10;
                        let block = if owner % 2 == 1 {
                            let off = owner >> shift;
                            head[3] = 0x4000;
                            n = refs;
                            Some([
                                31 + off,
                                0x2000u64.wrapping_sub(off),
                                12 + off,
                                (owner >> bits) & mask,
                                refs,
                            ])
                        } else {
                            None
                        };
                        assert_eq!(r.promotion, block);
                        let end = pos + payload;
                        let tail = [head[0] + end, head[1] - end, head[2] - end, head[3]];
                        head[1] = end;
                        head[2] = end;
                        head[0] += pos;
                        head[1] -= pos;
                        assert_eq!(r.descriptor, [table, head[0], head[1], head[3]]);
                        assert_eq!([b.data, b.length, b.capacity, b.owner], tail);
                        assert_eq!([b.references, b.cursor], [n, reset]);
                    }
                    count += 1;
                }
            }
        }
    }
    let mut b = LiteralBuffer {
        data: 8,
        length: 8,
        capacity: 8,
        owner: 8,
        references: i64::MAX as u64 - 1,
        cursor: 0,
    };
    assert!(b.split_raw(0, 0, 0).is_some());
    assert!(b.split_raw(0, 0, 0).is_none());
    b.cursor = u64::MAX;
    b.references = 1;
    assert!(b.split_raw(1, 0, 0).is_none());
    assert!(b.split_raw(0, 1, 0).is_none());
    println!("{count} split cases and four count/carry checks passed");
}
