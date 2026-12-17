use evm::precompiles::*;

const BASE: u64 = 0x2_0000_0000;
fn put(image: &mut [u8], at: usize, value: u64) {
    image[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
fn fixture() -> Vec<u8> {
    let mut image = vec![0; 0xc00];
    for (field, data, count) in [
        (0x18, 0x300, 2),
        (0x30, 0x400, 3),
        (0x60, 0x900, 2),
        (0xf0, 0xa00, 2),
    ] {
        put(&mut image, field, BASE + data);
        put(&mut image, field + 8, count);
    }
    for i in 0..2 {
        let token = i + 1;
        put(&mut image, 0x300 + i * 32, token as u64);
        put(
            &mut image,
            0x400 + token * 344 + 88,
            BASE + 0x880 + i as u64 * 8,
        );
        put(&mut image, 0x400 + token * 344 + 96, 1);
        put(&mut image, 0x880 + i * 8, i as u64);
        put(&mut image, 0x900 + i * 24 + 8, token as u64);
        put(&mut image, 0x900 + i * 24 + 16, 3);
    }
    put(&mut image, 0xa98, 9);
    put(&mut image, 0xab8, 1);
    put(&mut image, 0xad8, 2);
    put(&mut image, 0xb38, 3);
    image
}

fn run(image: &[u8], books: &[SpotBook], id: u32) -> Option<ReadPrecompileOutput> {
    let mut input = [0; 32];
    input[28..].copy_from_slice(&id.to_be_bytes());
    SpotSnapshot {
        image,
        base: BASE,
        state: BASE,
    }
    .execute(&input, 3112, books)
}

#[test]
fn dense_entry_and_membership_controls() {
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
    let mut image = fixture();
    let expected = |price| {
        let mut bytes = vec![0; 32];
        bytes[31] = price;
        Some(ReadPrecompileOutput::Ok {
            gas_used: 3112,
            bytes,
        })
    };
    assert_eq!(run(&image, &books, 100_000_030), expected(27));
    assert_eq!(run(&image, &[], 0), None);
    assert_eq!(run(&image[..0xb3f], &books, 0), None);
    for (offset, value) in [(0x38, u64::MAX), (0xa98, 3), (0x920, 1), (0x5b0, BASE - 8)] {
        let mut corrupt = image.clone();
        put(&mut corrupt, offset, value);
        assert_eq!(run(&corrupt, &books, 0), None);
    }
    put(&mut image, 0x5b8, 2);
    put(&mut image, 0x5b0, 0);
    assert_eq!(
        run(&image, &books, 100_000_030),
        Some(ReadPrecompileOutput::Error("Invalid spot".into()))
    );
    assert_eq!(run(&image, &books, 0), expected(50));
}

fn context_image(books: &[SpotBook; 2]) -> Vec<u8> {
    let mut image = fixture();
    image.resize(0x2400, 0);
    put(&mut image, 0xc10, BASE);
    put(&mut image, 0xc28, BASE + 0xd00);
    put(&mut image, 0xd08, BASE + 0xe00);
    put(&mut image, 0xd10, 2);
    for (i, book) in books.iter().enumerate() {
        let row = 0xe00 + i * 0x120;
        put(&mut image, row + 0x108, book.last_price);
        for (j, &key) in book.first_levels.iter().enumerate() {
            let side = row + 0xa8 + j * 32;
            let data = 0x1100 + i * 0x800 + j * 0x200;
            put(&mut image, side + 8, BASE + data as u64);
            put(&mut image, side + 24, u64::from(key != 0));
            if j == 0 {
                put(&mut image, side, 2);
                put(&mut image, side + 16, 1);
                put(&mut image, data + 0x88, key as u64);
            } else {
                put(&mut image, side, 1 << 63);
                put(&mut image, data + 0x588, key as u64);
                image[data + 0x5e2] = u8::from(key != 0);
            }
        }
    }
    image
}

fn native(image: &[u8], id: u32, gas: u64) -> Option<ReadPrecompileOutput> {
    let mut input = [0; 32];
    input[28..].copy_from_slice(&id.to_be_bytes());
    SpotSnapshot::execute_context(image, BASE, BASE + 0xc00, &input, gas)
}

#[test]
fn context_routes_only_reachable_books() {
    let mut image = context_image(&[
        SpotBook {
            first_levels: [-10, 90],
            last_price: 50,
        },
        SpotBook {
            first_levels: [-99_999_970, 99_999_980],
            last_price: 99_999_975,
        },
    ]);
    let expected = |price| {
        let mut bytes = vec![0; 32];
        bytes[31] = price;
        Some(ReadPrecompileOutput::Ok {
            gas_used: 3112,
            bytes,
        })
    };
    assert_eq!(native(&image, 100_000_030, 3112), expected(27));
    for (field, value) in [
        (0xc10, 0),
        (0xc28, 0),
        (0xd08, u64::MAX),
        (0xd10, 1),
        (0xfd0, 0),
    ] {
        let mut bad = image.clone();
        put(&mut bad, field, value);
        assert_eq!(native(&bad, 0, 3112), None, "{field:x}");
    }
    put(&mut image, 0xd10, 1);
    put(&mut image, 0x210, BASE + 0x2200);
    put(&mut image, 0x2208, 1);
    image[0x2262] = 1;
    assert_eq!(native(&image, 0, 3112), expected(50));
    assert_eq!(native(&image, 100_000_031, 3112), None);
}

#[test]
fn admission_before_state_but_pricing_before_final_gas() {
    use ReadPrecompileOutput::{Error, OutOfGas};
    assert_eq!(native(&[], 0, 2055), Some(OutOfGas));
    assert_eq!(native(&[], 0, 2056), None);
    assert_eq!(
        SpotSnapshot::execute_context(&[], BASE, 0, &[0; 31], 2023),
        Some(Error("Invalid input".into()))
    );
    let mut image = fixture();
    image.resize(0xc18, 0);
    put(&mut image, 0xc10, BASE);
    put(&mut image, 0x18, 0);
    assert_eq!(
        native(&image, 2, 2056),
        Some(Error("Spot asset 2 is out of range.".into()))
    );
    assert_eq!(native(&image, 1, 3111), None);
    let books = [SpotBook {
        first_levels: [0; 2],
        last_price: 8,
    }; 2];
    let mut complete = context_image(&books);
    assert_eq!(native(&complete, 1, 3111), Some(OutOfGas));
    put(&mut complete, 0xc28, 0);
    assert_eq!(native(&complete, 1, 3111), None);
}

#[test]
fn direct_tree_hit_skips_maps_but_requires_local_book() {
    let books = [SpotBook {
        first_levels: [-10, 90],
        last_price: 50,
    }; 2];
    let mut image = context_image(&books);
    let mut bytes = vec![0; 32];
    bytes[31] = 50;
    let expected = Some(ReadPrecompileOutput::Ok {
        gas_used: 3112,
        bytes,
    });
    put(&mut image, 0x210, BASE + 0x2200);
    put(&mut image, 0x218, 1);
    put(&mut image, 0x2208, 1);
    image[0x2262] = 1;
    put(&mut image, 0x2270, BASE + 0x2300);
    put(&mut image, 0x2308, 2);
    image[0x2362] = 1;
    put(&mut image, 0x68, u64::MAX);
    assert_eq!(run(&image, &books, 1), expected);
    assert_eq!(native(&image, 1, 3112), expected);
    assert_eq!(
        native(&image, 1, 3111),
        Some(ReadPrecompileOutput::OutOfGas)
    );
    assert_eq!(native(&image, 100_000_031, 3112), None);
    assert_eq!(run(&image, &books[..1], 1), None);
    put(&mut image, 0x2308, 3);
    assert_eq!(native(&image, 1, 3112), None);
    put(&mut image, 0x2308, 2);
    put(&mut image, 0xd10, 1);
    assert_eq!(native(&image, 1, 3111), None);
}

#[test]
fn direct_map_miss_does_not_need_memberships() {
    let books = [SpotBook {
        first_levels: [-10, 90],
        last_price: 50,
    }; 2];
    let mut bytes = vec![0; 32];
    bytes[31] = 50;
    let local = Some(ReadPrecompileOutput::Ok {
        gas_used: 3112,
        bytes,
    });
    let mut image = context_image(&books);
    put(&mut image, 0x38, u64::MAX);
    put(&mut image, 0x68, 1);
    put(&mut image, 0xf8, 1);
    // Key 9 differs from the selected pair 3.
    assert_eq!(native(&image, 0, 3112), local);
    assert_eq!(run(&image, &books, 0), local);
    put(&mut image, 0xa98, 3);
    assert_eq!(native(&image, 0, 3112), None);
    assert_eq!(run(&image, &books, 0), None);
    put(&mut image, 0xf0, 0);
    assert_eq!(native(&image, 0, 3112), None);
    // Token 2 misses the reverse map before the unavailable pair key.
    assert_eq!(native(&image, 1, 3112), local);
    assert_eq!(
        native(&image, 1, 3111),
        Some(ReadPrecompileOutput::OutOfGas)
    );
    assert_eq!(native(&image, 100_000_031, 3112), None);
    put(&mut image, 0x60, BASE + 0x23f0);
    put(&mut image, 0x23f8, 2);
    put(&mut image, 0xf8, 0);
    assert_eq!(native(&image, 1, 3112), None);
    assert_eq!(native(&image, 0, 3112), local);
    put(&mut image, 0xd10, 0);
    assert_eq!(native(&image, 0, 3111), None);
}

#[test]
fn encoded_misses_precede_reverse_membership_and_price() {
    let mut image = fixture();
    image.resize(0xc30, 0);
    put(&mut image, 0xc10, BASE);
    put(&mut image, 0x68, u64::MAX);
    let invalid = Some(ReadPrecompileOutput::Error("Invalid spot".into()));
    for count in 0..=2 {
        put(&mut image, 0xf8, count);
        assert_eq!(native(&image, 100_000_041, 2056), invalid);
        assert_eq!(run(&image, &[], 100_000_040), invalid);
    }
    assert_eq!(
        native(&image, 100_000_041, 2055),
        Some(ReadPrecompileOutput::OutOfGas)
    );
    assert_eq!(native(&image, 100_000_031, 3112), None);
    put(&mut image, 0xf8, 1);
    put(&mut image, 0xf0, 0);
    assert_eq!(native(&image, 100_000_041, 3112), None);
    put(&mut image, 0xf8, 0);
    assert_eq!(native(&image, 100_000_041, 3112), invalid);
}

#[test]
fn encoded_membership_checks_only_selected_count_before_reverse() {
    let mut image = fixture();
    image.resize(0xc30, 0);
    put(&mut image, 0xc10, BASE);
    put(&mut image, 0x60, 0);
    put(&mut image, 0x5b0, 0);
    put(&mut image, 0x5b8, 1 << 32 | 1);
    let invalid = Some(ReadPrecompileOutput::Error("Invalid spot".into()));
    assert_eq!(native(&image, 100_000_030, 2056), invalid);
    assert_eq!(native(&image, 100_000_031, 2056), None);
    put(&mut image, 0xab8, 3);
    assert_eq!(native(&image, 100_000_030, 2056), None);
    put(&mut image, 0xab8, 1);
    put(&mut image, 0x30, BASE + 0xc30 - 0x158 - 0x68);
    // The selected count ends exactly at the image boundary.
    assert_eq!(native(&image, 100_000_030, 2056), invalid);
    assert_eq!(run(&image[..0xc2f], &[], 100_000_030), None);
    put(&mut image, 0xc28, 1);
    assert_eq!(native(&image, 100_000_030, 2056), None);
}

#[test]
fn stored_identity_precedes_unrelated_memberships_and_books() {
    let mut image = fixture();
    put(&mut image, 0x460, 1); // missing payload for unused token zero
    put(&mut image, 0x300, 2);
    let invalid = Some(ReadPrecompileOutput::Error("Invalid spot".into()));
    assert_eq!(run(&image, &[], 100_000_030), invalid);
    put(&mut image, 0x880, 2); // resolved spot is out of bounds
    assert_eq!(run(&image, &[], 100_000_030), None);
    put(&mut image, 0x880, 0);
    put(&mut image, 0x300, 1);
    put(&mut image, 0x68, 1);
    put(&mut image, 0x60, BASE + 0xbf0);
    put(&mut image, 0xbf8, 2); // missing reverse value on a key miss
    assert_eq!(run(&image, &[], 100_000_030), invalid);
    put(&mut image, 0xbf8, 1);
    assert_eq!(run(&image, &[], 100_000_030), None);
}

#[test]
fn encoded_tree_hit_requires_identity_but_only_local_book() {
    let books = [SpotBook {
        first_levels: [-10, 90],
        last_price: 50,
    }; 2];
    let mut image = context_image(&books);
    put(&mut image, 0x210, BASE + 0x2200);
    put(&mut image, 0x2208, 1);
    image[0x2262] = 1;
    put(&mut image, 0x708, 0); // unavailable token two membership
    put(&mut image, 0xd10, 1);
    let expected = run(&image, &books[..1], 0);
    assert!(matches!(expected, Some(ReadPrecompileOutput::Ok { .. })));
    assert_eq!(native(&image, 100_000_030, 3112), expected);
    put(&mut image, 0x910, 4);
    assert_eq!(
        native(&image, 100_000_030, 3112),
        Some(ReadPrecompileOutput::Error("Invalid spot".into()))
    );
}

#[test]
fn paired_price_needs_only_selected_rows_and_complement_inputs() {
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
    let expected = native(&image, 0, 3112);
    assert!(matches!(&expected, Some(ReadPrecompileOutput::Ok { bytes, .. }) if bytes[31] == 27));
    put(&mut image, 0x460, 1);
    for id in [0, 100_000_030] {
        assert_eq!(native(&image, id, 3112), expected);
        assert_eq!(run(&image, &books, id), expected);
        assert_eq!(run(&image, &books[..1], id), None);
        let mut incomplete = image.clone();
        put(&mut incomplete, 0x708, 0);
        assert_eq!(native(&incomplete, id, 3112), None);
        put(&mut incomplete, 0x710, 2);
        assert!(matches!(native(&incomplete, id, 3112),
            Some(ReadPrecompileOutput::Ok { bytes, .. }) if bytes[31] == 50));
        // Complement conversion reads the second spot's token.
        put(&mut incomplete, 0x710, 1);
        put(&mut incomplete, 0x708, BASE + 0x888);
        put(&mut incomplete, 0x18, BASE + 0x23e0);
        put(&mut incomplete, 0x23e0, 1);
        assert_eq!(native(&incomplete, id, 3112), None);
    }
    put(&mut image, 0x5b8, 0);
    put(&mut image, 0x708, 0);
    // Both members are visited before the first status is tested.
    assert_eq!(native(&image, 0, 3112), None);
}

#[test]
fn pricing_accepts_partial_arrays_at_the_capture_boundary() {
    let books = [SpotBook {
        first_levels: [-10, 90],
        last_price: 50,
    }; 2];
    let original = context_image(&books);
    let expected = native(&original, 100_000_030, 3112);
    assert!(matches!(expected, Some(ReadPrecompileOutput::Ok { .. })));
    // Relocate one array at a time. Only through the final selected
    // qword is captured, but the native array has many more entries.
    for (header, start, stop) in [(0x18, 0x300, 0x328), (0x30, 0x400, 0x718)] {
        let mut image = original.clone();
        put(&mut image, header, BASE + original.len() as u64);
        put(&mut image, header + 8, 4096);
        image.extend_from_slice(&original[start..stop]);
        for id in [0, 100_000_030] {
            assert_eq!(native(&image, id, 3112), expected);
            assert_eq!(native(&image[..image.len() - 1], id, 3112), None);
        }
    }
}

#[test]
fn reverse_probe_checks_candidates_before_empty_and_stops_on_corruption() {
    let mut image = fixture();
    put(&mut image, 0x70, BASE + 0x2c0);
    put(&mut image, 0x78, 15);
    // Zero seeds, token one hashes to bucket nine with tag 15.
    image[0x2c0..0x2e0].fill(255);
    let invalid = Some(ReadPrecompileOutput::Error("Invalid spot".into()));
    assert_eq!(run(&image, &[], 100_000_030), invalid);
    image[0x2d2] = 15; // wrapped lane for bucket two
    put(&mut image, 0x2a8, 2);
    assert_eq!(run(&image, &[], 100_000_030), None);
    put(&mut image, 0x2a8, 1); // same tag, wrong token
    assert_eq!(run(&image, &[], 100_000_030), invalid);
    image[0x2c0..0x2e0].fill(128); // no empty and no matches
    assert_eq!(run(&image, &[], 100_000_030), None);
    put(&mut image, 0x78, 14);
    image[0x2c0..0x2e0].fill(255);
    assert_eq!(run(&image, &[], 100_000_030), None);
}

#[test]
fn encoded_identity_probes_the_stored_pair_separately() {
    let mut image = fixture();
    put(&mut image, 0x100, BASE + 0x2c0);
    put(&mut image, 0x108, 15);
    image[0x2c0..0x2e0].fill(255);
    // Zero seeds. Pair three is in bucket ten, dense slot one.
    image[0x2ca] = 126;
    image[0x2da] = 126;
    put(&mut image, 0x268, 1);
    put(&mut image, 0x910, 9);
    let invalid = Some(ReadPrecompileOutput::Error("Invalid spot".into()));
    assert_eq!(run(&image, &[], 100_000_030), invalid);
    // Pair nine starts at bucket zero. A corrupt candidate encountered
    // on the second lookup is distinct from a readable identity mismatch.
    image[0x2c0] = 90;
    image[0x2d0] = 90;
    put(&mut image, 0x2b8, 2);
    assert_eq!(run(&image, &[], 100_000_030), None);
    put(&mut image, 0x2b8, 0);
    assert_eq!(run(&image, &[], 100_000_030), invalid);
}
