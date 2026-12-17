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
        let p = 0x400 + i * 1296;
        put(&mut m, p + 16, n);
        put(&mut m, p + 336, B + 8192 + i as u64 * 1296);
        put(&mut m, p + 344, n);
    }
    for i in 8192..m.len() {
        m[i] = (i % 251) as u8;
    }
    let mut checks = 0;
    let mut failures = 0;
    let mut check = |got: S, want: S| {
        checks += 1;
        if got != want {
            if failures < 3 {
                println!("case {checks} {got:?} expected {want:?}");
            }
            failures += 1;
        }
    };
    let gas = O(R::OutOfGas);
    let invalid = O(R::Error("Invalid input".into()));
    for line in std::fs::read_to_string(std::env::args().nth(1).unwrap())
        .unwrap()
        .lines()
    {
        let mut it = line.splitn(3, ' ');
        let k = it.next().unwrap();
        let key: [u8; 20] =
            std::array::from_fn(|i| u8::from_str_radix(&k[i * 2..i * 2 + 2], 16).unwrap());
        let id: u32 = it.next().unwrap().parse().unwrap();
        let text = it.next().unwrap();
        let call = |m: &[u8], data: &[u8], g| {
            dispatch_snapshot_read(m, B, B, &key, data, g, |_, _, _| {
                Some(R::Error("external".into()))
            })
        };
        let mut data = [0; 32];
        data[28..].copy_from_slice(&id.to_be_bytes());
        let want = |cost| match text.parse::<u64>() {
            Ok(v) => {
                let mut bytes = vec![0; 24];
                bytes.extend(v.to_be_bytes());
                O(R::Ok {
                    gas_used: cost,
                    bytes,
                })
            }
            Err(_) => O(R::Error(text.into())),
        };
        check(call(&m, &data, 3112), want(3112));
        check(
            call(&m, &data, 2056),
            if text.starts_with("Asset") {
                want(3112)
            } else {
                gas.clone()
            },
        );
        if id != 0 {
            continue;
        }
        for n in 0..=2001 {
            let mut input = vec![0; n];
            if n > 32 {
                input[32..].fill(255);
            }
            let first = 1000 + 33 * n as u64;
            for g in [first - 1, first, first + 1055, first + 1056] {
                check(
                    call(&m, &input, g),
                    if n > 2000 || g < first {
                        gas.clone()
                    } else if n < 32 {
                        invalid.clone()
                    } else if g < first + 1056 {
                        gas.clone()
                    } else {
                        want(first + 1056)
                    },
                );
            }
        }
        for i in 0..224 {
            let mut bad = data;
            bad[i / 8] |= 1 << (i % 8);
            check(call(&m, &bad, 2056), invalid.clone());
        }
        for (at, v) in [
            (8, 0),
            (0x108, u64::MAX),
            (0x550, 0),
            (0x558, 0),
            (0x550, u64::MAX),
        ] {
            let mut bad = m.clone();
            put(&mut bad, at, v);
            check(call(&bad, &data, 2056), U);
            check(call(&bad, &data, 2055), gas.clone());
            check(call(&bad, &[], 1000), invalid.clone());
        }
        let end = 8192 + if key[19] == 6 { 40 } else { 8 };
        check(call(&m[..end], &data, 3112), want(3112));
        check(call(&m[..end - 1], &data, 3112), U);
    }
    println!("comparisons={checks} mismatches={failures}");
    assert_eq!(failures, 0);
}
