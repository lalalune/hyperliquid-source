#![allow(dead_code)]
include!("../../../../src/evm/tests/spot_dense.rs");
use SnapshotRead::{Miss, Output, Unavailable};
fn word(gas_used: u64, value: u64) -> SnapshotRead {
    let mut bytes = vec![0; 24];
    bytes.extend(value.to_be_bytes());
    Output(ReadPrecompileOutput::Ok { gas_used, bytes })
}
fn main() {
    let table = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let keys: Vec<[u8; 20]> = table
        .chunks_exact(32)
        .map(|r| r[..20].try_into().unwrap())
        .collect();
    let spot = keys[9];
    let block = keys[10];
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
    let height = 0x01020304abcdef98;
    put(&mut image, 0xc30, BASE + 0x2200);
    put(&mut image, 0x2228, height);
    put(&mut image, 0xc38, BASE + 0x2300);
    let gas = Output(ReadPrecompileOutput::OutOfGas);
    let call = |img: &[u8], key: &[u8; 20], input: &[u8], limit| {
        dispatch_snapshot_read(img, BASE, BASE + 0xc00, key, input, limit, |_, _, _| {
            panic!("unexpected handoff")
        })
    };
    for suffix in 0..=u16::MAX {
        let mut key = [0; 20];
        key[18..].copy_from_slice(&suffix.to_be_bytes());
        assert_eq!(
            call(&[], &key, &[], 0),
            if keys.contains(&key) {
                Unavailable
            } else {
                Miss
            }
        );
    }
    for key in &keys {
        for bit in 0..144 {
            let mut invalid = *key;
            invalid[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(call(&[], &invalid, &[], 0), Miss);
        }
        if *key != spot && *key != block {
            let result = dispatch_snapshot_read(
                &image,
                BASE,
                BASE + 0xc00,
                key,
                &[42],
                12345,
                |id, data, limit| {
                    assert_eq!(
                        (id, data, limit),
                        (u16::from_be_bytes([key[18], key[19]]), &[42][..], 12345)
                    );
                    Some(ReadPrecompileOutput::Error("forwarded".into()))
                },
            );
            assert_eq!(
                result,
                Output(ReadPrecompileOutput::Error("forwarded".into()))
            );
        }
    }
    println!("suffix=65536 prefix=3024 external=19");
    for len in 0..=2001 {
        let input = vec![0; len];
        let pre = 1000 + 33 * len as u64;
        for limit in [pre - 1, pre, pre + 1055, pre + 1056, u64::MAX] {
            let admitted = len <= 2000 && limit >= pre;
            assert_eq!(
                call(&image, &block, &input, limit),
                if admitted && limit >= pre + 1056 {
                    word(pre + 1056, height)
                } else {
                    gas.clone()
                }
            );
            let mut bad = image.clone();
            put(&mut bad, 0xc30, 0);
            assert_eq!(
                call(&bad, &block, &input, limit),
                if admitted { Unavailable } else { gas.clone() }
            );
        }
    }
    println!("block phase boundaries=20020");
    image.resize(0x2800, 0);
    put(&mut image, 0x2300, BASE + 0x2400);
    put(&mut image, 0x2308, 1);
    for key in &keys {
        for edge in 0..=11 {
            // Eleven sorted keys straddling the query. Only the selected
            // edge is readable, with an optional exact match in the leaf.
            image[0x2400..].fill(0);
            image[0x24e6] = 11;
            let suffix = u16::from_be_bytes([key[18], key[19]]);
            for i in 0..11 {
                let v = suffix - 2 * edge as u16 + 2 * i as u16 + 1;
                image[0x241a + 20 * i..0x241c + 20 * i].copy_from_slice(&v.to_be_bytes());
            }
            let slot = 0x24e8 + 8 * edge;
            assert_eq!(call(&image, key, &[], 0), Unavailable);
            put(&mut image, slot, BASE + 0x2600);
            image[0x26e6] = 1;
            image[0x2608..0x261c].copy_from_slice(key);
            assert_eq!(call(&image[..0x26e8], key, &[], u64::MAX), gas);
            assert_eq!(call(&image[..0x26e7], key, &[], 0), Unavailable);
            image[0x26e6] = 12;
            assert_eq!(call(&image, key, &[], 0), Unavailable);
            image[0x26e6] = 1;
            image[0x2608] = 1;
            if *key == spot {
                for id in [0u32, 100_000_030] {
                    let mut input = [0; 32];
                    input[28..].copy_from_slice(&id.to_be_bytes());
                    assert_eq!(call(&image, key, &input, 3112), word(3112, 27));
                    assert_eq!(call(&image, key, &input, 3111), gas);
                }
            } else if *key == block {
                assert_eq!(call(&image, key, &[], 2056), word(2056, height));
            }
            image[0x2408..0x241c].copy_from_slice(key);
            assert_eq!(call(&image[..0x24e8], key, &[], u64::MAX), gas);
        }
    }
    println!("tree=1260 enabled spot=48 enabled block=12 mismatches=0");
}
