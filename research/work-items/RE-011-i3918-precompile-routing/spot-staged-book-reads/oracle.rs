include!("../../../../src/evm/tests/spot_dense.rs");
fn main() {
    let mut bad = [0; 4];
    let mut total = 0;
    for case in 0..4 {
        let books = [
            SpotBook {
                first_levels: [-10, 90],
                last_price: 50,
            },
            SpotBook {
                first_levels: [-99_999_970, 99_999_980],
                last_price: 99_999_975,
            },
        ];
        let mut image = context_image(&books);
        // Relocate the vector after every referenced level. Use a ring on
        // the peer's second side so +0xe0 is a mandatory qword load.
        put(&mut image, 0xfe8, 1);
        put(&mut image, 0x1b00, 99_999_980);
        match case {
            0 => put(&mut image, 0x1988, (-100_000_000i64) as u64),
            1 => put(&mut image, 0x5b8, 0),
            2 => put(&mut image, 0x880, 1),
            _ => {}
        }
        put(&mut image, 0xd08, BASE + 0x2400);
        image.extend_from_within(0xe00..0x1040);
        for len in 0..=0x120 {
            for id in [0, 100_000_030] {
                let expected = if matches!(case, 1 | 2) && id != 0 {
                    Some(ReadPrecompileOutput::Error("Invalid spot".into()))
                } else if len < if case == 3 { 0x110 } else { 0xe8 } {
                    None
                } else {
                    let mut bytes = vec![0; 32];
                    bytes[31] = if case == 3 { 27 } else { 50 };
                    Some(ReadPrecompileOutput::Ok {
                        gas_used: 3112,
                        bytes,
                    })
                };
                let actual = native(&image[..0x2520 + len], id, 3112);
                if actual != expected {
                    if bad[case] == 0 {
                        println!("case={case} len={len:#x} id={id} actual={actual:?} expected={expected:?}");
                    }
                    bad[case] += 1;
                }
                total += 1;
            }
        }
    }
    println!("comparisons={total} mismatches={bad:?}");
    assert_eq!((total, bad), (2312, [0; 4]));

    // An exclusion hit avoids both peer stages, but still needs local +0x108.
    let local = SpotBook {
        first_levels: [-10, 90],
        last_price: 50,
    };
    let mut image = context_image(&[local, local]);
    put(&mut image, 0x210, BASE + 0x2200);
    put(&mut image, 0x2208, 1);
    image[0x2262] = 1;
    put(&mut image, 0xd08, BASE + 0x2400);
    image.extend_from_within(0xe00..0xf20);
    let expected = run(&image, &[local], 0);
    assert!(matches!(expected, Some(ReadPrecompileOutput::Ok { ref bytes, .. }) if bytes[31]==50));
    for len in 0..=0x120 {
        let result = native(&image[..0x2400 + len], 0, 3112);
        if len < 0x110 {
            assert_eq!(result, None);
        } else {
            assert_eq!(result, expected);
        }
    }
    println!("local exclusion cutoffs=289 mismatches=0");
}
