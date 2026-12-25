use decimal::LiteralBuffer;

fn main() {
    let args: Vec<_> = std::env::args()
        .skip(1)
        .map(|x| u64::from_str_radix(&x, 16).unwrap())
        .collect();
    let [table, calls, reset]: [u64; 3] = args.try_into().unwrap();
    let mut count = 0;
    let lengths: &[(&[u8], usize)] = &[
        (&[0], 0),
        (&[1], 1),
        (&[126], 126),
        (&[127, 0], 127),
        (&[127, 128, 0], 127),
        (&[127, 129, 128, 0], 128),
        (&[127, 128, 128, 128, 0], 127),
        (&[127, 128, 1], 255),
    ];
    for &(a, n) in lengths {
        for &(b, m) in lengths {
            for start in [0, 1, 17] {
                for tag in [0u8, 16, 64] {
                    for owner in [0x4000, 0x7d] {
                        for tail in [0, 3, 32] {
                            let mut input = vec![255; start];
                            input.push(tag);
                            input.extend(a);
                            let x = input.len();
                            input.resize(x + n, 97);
                            input.extend(b);
                            let y = input.len();
                            input.resize(y + m, 98);
                            let cut = input.len() as u64;
                            input.resize(input.len() + tail, 99);
                            let mut buf = LiteralBuffer {
                                data: 4096,
                                length: input.len() as u64,
                                capacity: input.len() as u64 + 5,
                                owner,
                                references: 5,
                                cursor: start as u64,
                            };
                            let [name, value] = buf.raw_pair(&input, tag == 64, 0x8000).unwrap();
                            let shared = if owner == 0x4000 { owner } else { 0x8000 };
                            assert_eq!(name.descriptor, [table, 4096 + x as u64, n as u64, shared]);
                            assert_eq!(
                                value.descriptor,
                                [table, 4096 + y as u64, m as u64, shared]
                            );
                            assert_eq!(name.promotion.is_some(), owner != shared);
                            assert_eq!(value.promotion, None);
                            assert_eq!(
                                buf,
                                LiteralBuffer {
                                    data: 4096 + cut,
                                    length: tail as u64,
                                    capacity: tail as u64 + 5,
                                    owner: shared,
                                    references: if owner == shared {
                                        5 + calls
                                    } else {
                                        1 + calls
                                    },
                                    cursor: reset
                                }
                            );
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    for input in [
        &[][..],
        &[1],
        &[0, 0],
        &[0, 128, 0],
        &[0, 0, 128],
        &[0, 0, 1],
        &[0, 127, 128],
    ] {
        let mut b = LiteralBuffer {
            data: 4096,
            length: input.len() as u64,
            capacity: 32,
            owner: 8,
            references: 1,
            cursor: 0,
        };
        let before = b;
        assert!(b.raw_pair(input, false, 0).is_none());
        assert_eq!(before, b);
    }
    println!("{count} raw pairs and seven excluded routes passed");
}
