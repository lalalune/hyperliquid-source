use evm::precompiles::*;

const BASE: u64 = 0x1_0000_0000;
fn put(image: &mut [u8], offset: usize, value: u64) {
    image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
fn snapshot(image: &[u8]) -> SpotSnapshot<'_> {
    SpotSnapshot {
        image,
        base: BASE,
        state: BASE,
    }
}

#[test]
fn every_unsigned_edge_and_separator() {
    let mut image = [0; 0x1100];
    put(&mut image, 0x18, BASE + 0x240);
    put(&mut image, 0x20, 2);
    put(&mut image, 0x210, BASE + 0x300);
    put(&mut image, 0x218, 1);
    image[0x362] = 11;
    let mut keys = std::collections::BTreeSet::new();
    for i in 0..12 {
        let leaf = 0x400 + i * 0x100;
        put(&mut image, 0x368 + i * 8, BASE + leaf as u64);
        image[leaf + 0x62] = 5;
        for j in 0..6 {
            let rank = i * 6 + j;
            let key = if rank == 71 {
                u64::MAX
            } else {
                (rank as u64) << 57
            };
            put(
                &mut image,
                if j == 5 && i != 11 {
                    0x308 + i * 8
                } else {
                    leaf + 8 + j * 8
                },
                key,
            );
            keys.insert(key);
        }
    }
    image[0xf62] = 6;
    for &key in &keys {
        for query in [key.wrapping_sub(1), key, key.wrapping_add(1)] {
            put(&mut image, 0x260, query);
            assert_eq!(
                snapshot(&image).pricing_route(1),
                Some((query, keys.contains(&query)))
            );
        }
    }
    assert_eq!(snapshot(&image).pricing_route(2), None);
    image[0x362] = 12;
    assert_eq!(snapshot(&image).pricing_route(1), None);
    image[0x362] = 11;
    put(&mut image, 0x368, BASE - 1);
    assert_eq!(snapshot(&image).pricing_route(0), None);
    put(&mut image, 0x218, u64::MAX);
    assert_eq!(snapshot(&image).pricing_route(0), None);
}

#[test]
fn exclusion_changes_the_median() {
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
    let state = SpotReadState {
        spot_tokens: &[2, 1],
        token_spots: &[vec![], vec![1], vec![0]],
        pairs: &[(3, [2, 1])].into(),
        token_pairs: &[(1, 3), (2, 3)].into(),
    };
    let mut image = [0; 0x400];
    put(&mut image, 0x18, BASE + 0x140);
    put(&mut image, 0x20, 2);
    put(&mut image, 0x140, 2);
    let price = |bytes: &[u8]| state.snapshot_price(0, &books, snapshot(bytes));
    assert_eq!(price(&image[..0x218]), Some(27));
    put(&mut image, 0x210, BASE + 0x300);
    put(&mut image, 0x308, 2);
    image[0x362] = 1;
    assert_eq!(price(&image), Some(50));
    assert_eq!(price(&image[..0x363]), None);
    put(&mut image, 0x140, 1);
    assert_eq!(price(&image), None);
}
