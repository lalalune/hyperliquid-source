use super::*;

fn set(row: &mut [u8], off: usize, v: u64) {
    row[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn chain() {
    let mut a = [[0; 24]; 2];
    let mut b = a;
    let mut c = [[0; 120]; 2];
    set(&mut a[1], 8, 1);
    set(&mut a[1], 16, 9);
    set(&mut b[1], 8, 9);
    set(&mut b[1], 16, 17);
    set(&mut c[1], 112, 17);
    set(&mut c[1], 48, 9);
    let routes = SpotRoutes {
        first: &a,
        second: &b,
        records: &c,
        metadata: &[[0; 344]; 2],
        pairs: &[[0; 32]],
        lists: &[&[], &[0]],
    };
    for seed in 0..64u64 {
        for mode in 0..=6 {
            let mut lanes = [[254; 80]; 3];
            let mut slots = [[0; 64]; 3];
            let seeds = [0, 1, 2].map(|i| [seed + i, seed.wrapping_mul(123456789123456789)]);
            let hashes = std::array::from_fn::<_, 3, _>(|i| {
                hash::fresh_hash(seeds[i][0], seeds[i][1], [1, 9, 17][i])
            });
            for (i, h) in hashes.into_iter().enumerate() {
                let step = (seed as usize + i) % 4;
                let pos = (h as usize + 8 * step * (step + 1)) % 64;
                lanes[i][pos] = 255;
                lanes[i][(pos + 1) % 64] = (h >> 57) as u8;
                let last = (pos + 15) % 64;
                lanes[i][last] = (h >> 57) as u8;
                slots[i][last] = if mode == i + 1 {
                    0
                } else if mode == i + 4 {
                    2
                } else {
                    1
                };
                lanes[i].copy_within(0..16, 64);
            }
            let idx = std::array::from_fn(|i| SpotIndex {
                controls: &lanes[i],
                buckets: &slots[i],
                seeds: seeds[i],
            });
            let mut calls = 0;
            let value = routes.indexed_value(&idx, 1, 199, |p| {
                assert_eq!(p, 0);
                calls += 1;
                37
            });
            let code = match value {
                Ok(SpotQuote::Missing) => 0,
                Ok(SpotQuote::Converted(Some(73))) => 1,
                Err(IndexError::Candidate { index: 2, count: 2 }) => 2,
                _ => panic!("unexpected indexed quote"),
            };
            assert_eq!(calls, usize::from(code == 1));
            assert_eq!(
                code,
                match mode {
                    0 => 0,
                    1..=3 => 1,
                    _ => 2,
                }
            );
            println!(
                "I {seed} {mode} {} {} {} {code} {calls}",
                hashes[0], hashes[1], hashes[2]
            );
        }
    }
}

#[test]
fn bypass_and_corruption() {
    let index = SpotIndex {
        controls: &[],
        buckets: &[],
        seeds: [0; 2],
    };
    assert_eq!(index.find(&[[0; 24]], 0, 8, 16), Ok(Some(0)));
    assert_eq!(
        index.find(&[[0; 24]; 2], 0, 8, 16),
        Err(IndexError::InvalidTable)
    );
    let full = SpotIndex {
        controls: &[254; 32],
        buckets: &[0; 16],
        ..index
    };
    assert_eq!(
        full.find(&[[0; 24]; 2], 0, 8, 16),
        Err(IndexError::InvalidTable)
    );
}
