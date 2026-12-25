use decimal::{HeaderRing, IndexedValue::*, LiteralBuffer};

fn buffer(len: usize, start: usize, owner: u64) -> LiteralBuffer {
    LiteralBuffer {
        data: 4096,
        length: len as u64,
        capacity: len as u64 + 10,
        owner,
        references: 3,
        cursor: start as u64,
    }
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let rows = std::fs::read_to_string(&args[1]).unwrap();
    let table = u64::from_str_radix(&args[2], 16).unwrap();
    let threshold = args[3].parse::<u8>().unwrap();
    let delta = args[4].parse::<u8>().unwrap();
    let ring = HeaderRing {
        capacity: 4,
        head: 3,
        base: 8192,
        length: 2,
    };
    let mut cases = 0;
    for row in rows.lines() {
        let a: Vec<_> = row.split_whitespace().collect();
        let index = a[0].parse::<u8>().unwrap();
        let tag = a[2].parse::<u8>().unwrap();
        let expected = if tag >= threshold { tag - delta } else { 0 };
        for (lead, mask) in [(0, 15), (16, 15), (64, 63)] {
            for start in [0, 3] {
                for owner in [0x4000, 1] {
                    for (prefix, len) in [
                        (&[0][..], 0),
                        (&[3], 3),
                        (&[127, 0], 127),
                        (&[127, 129, 128, 128, 0], 128),
                    ] {
                        let mut input = vec![255; start];
                        input.push(lead | index.min(mask));
                        if index >= mask {
                            input.extend([128 + index - mask, 0]);
                        }
                        input.extend(prefix);
                        let address = 4096 + input.len() as u64;
                        input.resize(input.len() + len, 97);
                        input.extend([0, 1, 2]);
                        let mut b = buffer(input.len(), start, owner);
                        let Some(Dispatch {
                            header,
                            selector,
                            value,
                        }) = b.indexed_value(&input, lead == 64, ring, 0x8000)
                        else {
                            panic!()
                        };
                        assert_eq!(header, ring.lookup(index.into()).unwrap());
                        assert_eq!(selector, expected);
                        let shared = if owner == 1 { 0x8000 } else { owner };
                        assert_eq!(value.descriptor, [table, address, len as u64, shared]);
                        assert_eq!(value.promotion.is_some(), owner == 1);
                        assert_eq!(
                            b,
                            LiteralBuffer {
                                data: address + len as u64,
                                length: 3,
                                capacity: 13,
                                owner: shared,
                                references: if owner == 1 { 2 } else { 4 },
                                cursor: 0
                            }
                        );
                        cases += 1;
                    }
                }
            }
        }
    }
    assert_eq!(cases, 2928);
    let boundaries: &[(&[u8], _, _)] = &[
        (&[][..], Error(1), 0u64),
        (&[79][..], Error(0), 1),
        (&[127][..], Error(1), 1),
        (&[127, 1, 0][..], Error(5), 2),
        (&[126][..], CloneAt(8192 + 216), 1),
        (&[127, 0, 4][..], CloneAt(8192), 2),
        (&[65, 2, 0][..], Error(2), 2),
        (&[65, 130, 0][..], Error(2), 2),
        (&[65, 127][..], Error(1), 2),
        (&[65, 255, 128, 128, 128, 128][..], Error(11), 6),
        (
            &[65, 129, 0][..],
            Encoded {
                header: ring.lookup(1).unwrap(),
                length: 1,
            },
            2,
        ),
    ];
    for (bytes, want, cursor) in boundaries {
        let mut b = buffer(bytes.len(), 0, 1);
        let mut after = b;
        after.cursor = *cursor;
        assert_eq!(&b.indexed_value(bytes, true, ring, 0x8000).unwrap(), want);
        assert_eq!(b, after);
    }
    for bytes in [&[64, 0][..], &[65, 0]] {
        let mut b = buffer(bytes.len(), 0, 1);
        let old = b;
        assert_eq!(b.indexed_value(bytes, true, ring, 0), None);
        assert_eq!(b, old);
    }
    println!(
        "{cases} dispatches, {} scan boundaries and 2 exclusions passed",
        boundaries.len()
    );
}
