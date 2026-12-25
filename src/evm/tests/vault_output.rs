use evm::address_reads::execute_vault_precompile as execute;
use evm::ReadPrecompileOutput as Out;
use std::cell::Cell;

const USER: [u8; 20] = *b"abcdefghijklmnopqrst";
const VAULT: [u8; 20] = *b"1234567890ABCDEFGHIJ";

fn input(len: usize) -> Vec<u8> {
    let mut v = vec![0; 64];
    v[12..32].copy_from_slice(&USER);
    v[44..64].copy_from_slice(&VAULT);
    v.resize(len, 255);
    v
}

#[test]
fn lookup_order_and_stores() {
    for len in [64, 65, 1999, 2000] {
        let gas = 3112 + 33 * len as u64;
        for value in [0, 1, 0x0102030405060708, 1 << 63, u64::MAX] {
            for limit in [gas - 1, gas, u64::MAX] {
                let step = Cell::new(0);
                let result = execute(
                    &input(len),
                    limit,
                    |key| {
                        assert_eq!(key, &VAULT);
                        assert_eq!(step.replace(1), 0);
                        Some(37)
                    },
                    |row, key| {
                        assert_eq!((*row, key), (37, &USER));
                        assert_eq!(step.replace(2), 1);
                        value
                    },
                    |row, key| {
                        assert_eq!((*row, key), (37, &USER));
                        assert_eq!(step.replace(3), 2);
                        ((1970 << 13) | 32, 2, 345_678_901)
                    },
                    |_, _| panic!(),
                );
                assert_eq!(step.get(), 3);
                let mut bytes = vec![0; 64];
                bytes[24..32].copy_from_slice(&value.to_be_bytes());
                bytes[56..].copy_from_slice(&86_402_345u64.to_be_bytes());
                assert_eq!(
                    result,
                    if limit < gas {
                        Out::OutOfGas
                    } else {
                        Out::Ok {
                            gas_used: gas,
                            bytes,
                        }
                    }
                );
            }
        }
    }
}

#[test]
fn fail_before_lookup_and_route_miss() {
    let run = |data: &[u8], gas| {
        execute(
            data,
            gas,
            |_| -> Option<()> { panic!() },
            |_, _| panic!(),
            |_, _| panic!(),
            |_, _| panic!(),
        )
    };
    for len in 0..64 {
        assert_eq!(
            run(&input(len), u64::MAX),
            Out::Error("Invalid input".into())
        );
    }
    for i in (0..12).chain(32..44) {
        let mut data = input(64);
        data[i] = 1;
        assert_eq!(run(&data, 3111), Out::OutOfGas);
        assert_eq!(run(&data, 3112), Out::Error("Invalid input".into()));
    }
    assert_eq!(run(&input(2001), u64::MAX), Out::OutOfGas);
    let miss = execute(
        &input(64),
        3112,
        |_| None::<()>,
        |_, _| panic!(),
        |_, _| panic!(),
        |tag, key| {
            assert_eq!((tag, key), (7, &VAULT));
            Err("missing".into())
        },
    );
    assert_eq!(miss, Out::Error("missing".into()));
    let special = execute(
        &input(64),
        5224,
        |_| None::<()>,
        |_, _| panic!(),
        |_, _| panic!(),
        |_, _| Ok([1, 2]),
    );
    let mut bytes = vec![0; 64];
    bytes[31] = 1;
    bytes[63] = 2;
    assert_eq!(
        special,
        Out::Ok {
            gas_used: 5224,
            bytes
        }
    );
}
