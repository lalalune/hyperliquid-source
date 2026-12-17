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
