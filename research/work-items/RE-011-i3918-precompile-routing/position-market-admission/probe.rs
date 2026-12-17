use evm::precompiles::{dispatch_snapshot_read, ReadPrecompileOutput as R, SnapshotRead as S};
use S::{Output as O, Unavailable as U};
const B: u64 = 1 << 34;
fn put(m: &mut [u8], p: usize, v: u64) {
    m[p..p + 8].copy_from_slice(&v.to_le_bytes())
}
fn main() {
    let mut m = vec![0u8; 0x3100];
    put(&mut m, 0x38, B + 0x80);
    put(&mut m, 8, B + 0x100);
    put(&mut m, 0x108, B + 0x400);
    put(&mut m, 0x110, 3);
    for (i, n) in [2, 0, 4].into_iter().enumerate() {
        put(&mut m, 0x410 + i * 1296, n);
    }
    let mut checked = 0;
    let mut failed = 0;
    let mut handoffs = 0;
    for line in std::fs::read_to_string(std::env::args().nth(1).unwrap())
        .unwrap()
        .lines()
    {
        let mut it = line.splitn(3, ' ');
        let k = it.next().unwrap();
        let key: [u8; 20] =
            std::array::from_fn(|i| u8::from_str_radix(&k[i * 2..i * 2 + 2], 16).unwrap());
        let asset: u32 = it.next().unwrap().parse().unwrap();
        let answer = it.next().unwrap();
        let mut check = |image: &[u8], input: &[u8], gas: u64, want: S| {
            let mut called = false;
            let got = dispatch_snapshot_read(image, B, B, &key, input, gas, |s, b, g| {
                assert_eq!(
                    (s, b, g),
                    (u16::from_be_bytes([key[18], key[19]]), input, gas)
                );
                called = true;
                Some(R::Error("external".into()))
            });
            checked += 1;
            handoffs += usize::from(called);
            if got != want || called != (want == O(R::Error("external".into()))) {
                if failed < 2 {
                    println!("{k} asset={asset} gas={gas} got={got:?} expected={want:?}");
                }
                failed += 1;
            }
        };
        let mut data = [0; 64];
        data[12..32].fill(0xff);
        data[60..].copy_from_slice(&asset.to_be_bytes());
        for gas in [3111, 3112, u64::MAX] {
            check(
                &m,
                &data,
                gas,
                if gas < 3112 {
                    O(R::OutOfGas)
                } else {
                    O(R::Error(answer.into()))
                },
            );
        }
        if asset == 0 {
            for n in 0..=2001 {
                let b = vec![0; n];
                let first = 1000 + 33 * n as u64;
                check(&m, &b, first - 1, O(R::OutOfGas));
                check(
                    &m,
                    &b,
                    first,
                    match n {
                        0..=63 => O(R::Error("Invalid input".into())),
                        64..=2000 => O(R::Error("external".into())),
                        _ => O(R::OutOfGas),
                    },
                );
            }
            for n in [0x117, 0x417] {
                check(&m[..n], &data, 3112, U);
            }
            let mut bad = m.clone();
            for ptr in [0, B - 1, u64::MAX] {
                put(&mut bad, 0x108, ptr);
                check(&bad, &data, 3112, U);
            }
            put(&mut bad, 0x110, 0);
            check(
                &bad,
                &data,
                3112,
                O(R::Error("Asset 0 is out of range.".into())),
            );
            data[0] = 1;
            check(
                &m[..0x100],
                &data,
                3112,
                O(R::Error("Invalid input".into())),
            );
        }
    }
    println!("checks={checked} handoffs={handoffs} mismatches={failed}");
    assert_eq!(failed, 0);
}
