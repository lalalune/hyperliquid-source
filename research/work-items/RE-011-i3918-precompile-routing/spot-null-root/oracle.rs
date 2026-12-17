include!("../../../../src/evm/tests/spot_dense.rs");
fn main() {
    let mut bad = 0;
    let mut total = 0;
    for root in [0, BASE + 0x1b00] {
        for height in [0, u64::MAX] {
            for count in [0, 1, u64::MAX] {
                let mut image = context_image(&[
                    SpotBook {
                        first_levels: [-10, 90],
                        last_price: 50,
                    },
                    SpotBook {
                        first_levels: [-100_000_000, 0],
                        last_price: 42,
                    },
                ]);
                put(&mut image, 0xff0, root);
                put(&mut image, 0xff8, height);
                put(&mut image, 0x1000, count);
                put(&mut image, 0xd08, BASE + 0x2400);
                image.extend_from_within(0xe00..0x1040);
                for len in 0..=0x120 {
                    for id in [0, 100_000_030] {
                        // Nonzero remaining with a zero-key leaf or impossible
                        // height is rejected by the capture adapter.
                        let expected = if len < 0xe0 || root != 0 && (len < 0xe8 || count != 0) {
                            None
                        } else {
                            let mut bytes = vec![0; 32];
                            bytes[31] = 50;
                            Some(ReadPrecompileOutput::Ok {
                                gas_used: 3112,
                                bytes,
                            })
                        };
                        let actual = native(&image[..0x2520 + len], id, 3112);
                        if actual != expected {
                            if bad == 0 {
                                println!("len={len:#x} id={id} root={root} count={count} actual={actual:?} expected={expected:?}");
                            }
                            bad += 1;
                        }
                        total += 1;
                    }
                }
            }
        }
    }
    println!("comparisons={total} mismatches={bad}");
    assert_eq!((total, bad), (6936, 0));
}
