include!("../../../../src/evm/tests/spot_dense.rs");
fn main() {
    let mut bad = [0; 4];
    let mut total = 0;
    for case in 0..4 {
        for a in [0, -1, -100000000, i64::MIN] {
            for b in [0, 1, 100000001, i64::MAX] {
                for last in [0, 1, 100000000, u64::MAX] {
                    let books = [
                        SpotBook {
                            first_levels: [-10, 90],
                            last_price: 50,
                        },
                        SpotBook {
                            first_levels: [a, b],
                            last_price: last,
                        },
                    ];
                    let mut image = context_image(&books);
                    // Only spot zero exists. Book one remains readable.
                    put(&mut image, 0x20, 1);
                    match case {
                        0 => put(&mut image, 0x5b8, 2),
                        1 => {
                            put(&mut image, 0xab8, 2);
                            put(&mut image, 0xad8, 1);
                            put(&mut image, 0x5b8, 0);
                        }
                        2 => put(&mut image, 0x880, 1),
                        _ => {}
                    }
                    // Any live level reaches the peer bounds edge before
                    // result inspection. Only case 3 reaches stored conversion.
                    let expected = if a != 0 || b != 0 || case == 3 {
                        None
                    } else {
                        let mut bytes = vec![0; 32];
                        bytes[31] = 50;
                        Some(ReadPrecompileOutput::Ok {
                            gas_used: 3112,
                            bytes,
                        })
                    };
                    for actual in [run(&image, &books, 0), native(&image, 0, 3112)] {
                        if actual != expected {
                            if bad[case] == 0 {
                                println!("case={case} levels={a},{b} last={last} actual={actual:?} expected={expected:?}");
                            }
                            bad[case] += 1;
                        }
                        total += 1;
                    }
                }
            }
        }
    }
    println!("comparisons={total} mismatches={bad:?}");
    assert_eq!((total, bad), (512, [0; 4]));
}
