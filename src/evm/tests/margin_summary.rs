use evm::address_reads::execute_margin_summary_precompile as execute;
use evm::ReadPrecompileOutput as Out;
use std::cell::Cell;

const USER: [u8; 20] = *b"0123456789abcdefghij";

fn input(index: u32) -> Vec<u8> {
    let mut data = vec![0; 64];
    data[28..32].copy_from_slice(&index.to_be_bytes());
    data[44..].copy_from_slice(&USER);
    data
}

#[test]
fn dispatch_and_gas_order() {
    let mut bad = input(1);
    bad[43] = 1;
    let mut tail = input(1);
    tail.resize(2001, 0xff);
    let mut cases = 0;
    for (data, gas, expected, calls) in [
        (&bad[..], 3111, Out::OutOfGas, 0),
        (&bad[..], 3112, Out::Error("Invalid input".into()), 0),
        (&bad[..63], u64::MAX, Out::Error("Invalid input".into()), 0),
        (&input(2)[..], 3112, Out::Error("dex".into()), 0),
        (&input(u32::MAX)[..], u64::MAX, Out::Error("dex".into()), 0),
        (&input(1)[..], 7335, Out::OutOfGas, 1),
        (
            &tail[..2000],
            71224,
            Out::Ok {
                gas_used: 71224,
                bytes: vec![0; 128],
            },
            1,
        ),
        (&tail[..], u64::MAX, Out::OutOfGas, 0),
    ] {
        let count = Cell::new(0);
        let result = execute(
            data,
            gas,
            &[10, 11],
            &99,
            |dex, key| {
                assert_eq!((*dex, *key), (11, USER));
                count.set(1);
                None
            },
            |dex, row| {
                assert_eq!((*dex, *row, count.get()), (11, 99, 1));
                count.set(2);
                (0, 0, 0, 0)
            },
            |tag| {
                assert_eq!(tag, 0x156);
                "dex".into()
            },
        );
        assert_eq!(result, expected);
        assert_eq!(count.get(), 2 * calls);
        cases += 1;
    }
    println!("{cases} ordering controls");
}

#[test]
fn output_stores() {
    let mut cases = 0;
    for lane in 0..4 {
        for raw in (0..64)
            .map(|n| 1u64 << n)
            .chain([0, u64::MAX, i64::MAX as u64])
        {
            let mut values = [0; 4];
            values[lane] = raw;
            let got = execute(
                &input(0),
                7336,
                &[17],
                &42,
                |dex, key| {
                    assert_eq!(*key, USER);
                    Some(dex)
                },
                |_, row| {
                    assert_eq!(*row, 17);
                    (values[0] as i64, values[1], values[2], values[3] as i64)
                },
                |_| unreachable!(),
            );
            // Target payload stores at +18,+38,+58,+78 hex. SAR only for lanes 0 and 3.
            let mut bytes = vec![0; 128];
            let end = [0x20, 0x40, 0x60, 0x80][lane];
            if matches!(lane, 0 | 3) && raw >> 63 != 0 {
                bytes[end - 32..end - 8].fill(255);
            }
            for n in 0..8 {
                bytes[end - 1 - n] = (raw >> (8 * n)) as u8;
            }
            assert_eq!(
                got,
                Out::Ok {
                    gas_used: 7336,
                    bytes
                }
            );
            cases += 1;
        }
    }
    println!("{cases} output store comparisons");
}
