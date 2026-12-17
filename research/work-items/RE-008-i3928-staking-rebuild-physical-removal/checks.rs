// SPDX-License-Identifier: MIT
#[path = "physical_removal.rs"]
mod recovery;
use recovery::InvalidView;
use std::collections::VecDeque;

type Remove<const N: usize> =
    fn(&mut [u64; 4], &mut [[u8; N]], u64, &mut [u8; N]) -> Result<bool, InvalidView>;

fn exercise<const N: usize>(remove: Remove<N>, niche: usize, none: &[u8]) -> usize {
    let mut cases = 0;
    let capacities: Vec<usize> = (0..=20).chain([31, 32, 33, 63, 64, 65]).collect();
    for cap in capacities {
        for head in 0..cap.max(1) {
            // Two extra rows are guards outside the declared allocation extent.
            let old: Vec<[u8; N]> = (0..cap + 2)
                .map(|p| {
                    std::array::from_fn(|b| {
                        (p.wrapping_mul(71) ^ b.wrapping_mul(29) ^ (b >> 3)) as u8
                    })
                })
                .collect();
            for live in 0..=cap {
                let logical: Vec<_> = (0..live).map(|i| old[(head + i) % cap]).collect();
                for index in (0..=live + 1).map(|v| v as u64).chain([u64::MAX]) {
                    let mut rows = old.clone();
                    let mut header = [cap as u64, 0xfedc_ba98_7654_3210, head as u64, live as u64];
                    let before = header;
                    let mut output = [0xa5; N];
                    let mut expected = [0xa5; N];
                    let mut reference: VecDeque<_> = logical.iter().copied().collect();
                    let got = remove(&mut header, &mut rows, index, &mut output).unwrap();
                    if index >= live as u64 {
                        expected[niche..niche + none.len()].copy_from_slice(none);
                        assert!(!got);
                        assert_eq!(rows, old);
                        assert_eq!(header, before);
                    } else {
                        assert!(got);
                        let index = index as usize;
                        expected = reference.remove(index).unwrap();
                        let prefix = index <= (live - 1) / 2;
                        let new_head = (head + usize::from(prefix)) % cap;
                        assert_eq!(
                            header,
                            [cap as u64, before[1], new_head as u64, live as u64 - 1]
                        );
                        // Independent immutable-snapshot mapping for every physical
                        // destination; no in-place shift algorithm in this oracle.
                        for physical in 0..cap + 2 {
                            let destination = if physical < cap {
                                (physical + cap - head) % cap
                            } else {
                                cap
                            };
                            let source = if prefix && (1..=index).contains(&destination) {
                                Some(destination - 1)
                            } else if !prefix && (index..live - 1).contains(&destination) {
                                Some(destination + 1)
                            } else {
                                None
                            };
                            assert_eq!(rows[physical], source.map_or(old[physical], |s| logical[s]),
                                "physical cap={cap} head={head} live={live} index={index} slot={physical}");
                        }
                        for (i, row) in reference.iter().enumerate() {
                            assert_eq!(&rows[(new_head + i) % cap], row);
                        }
                    }
                    assert_eq!(output, expected);
                    cases += 1;
                }
            }
        }
    }
    // Miss precedes every storage/header check, including absurd capacity/head.
    for live in [0, 1, u64::MAX] {
        let mut h = [u64::MAX, 0, u64::MAX, live];
        let before = h;
        let mut out = [0x5a; N];
        assert_eq!(remove(&mut h, &mut [], u64::MAX, &mut out), Ok(false));
        assert_eq!(h, before);
        let mut expected = [0x5a; N];
        expected[niche..niche + none.len()].copy_from_slice(none);
        assert_eq!(out, expected);
    }
    // Successful index with malformed extent must reject transactionally.
    for original in [
        [0, 99, 0, 1],
        [1, 99, 1, 1],
        [2, 99, 0, 3],
        [3, 99, 0, 1],
        [u64::MAX, 99, 0, 1],
        [2, 99, u64::MAX, 1],
    ] {
        let mut h = original;
        let mut rows = [[0x37; N]; 2];
        let mut out = [0x5a; N];
        assert_eq!(
            remove(&mut h, &mut rows, 0, &mut out),
            Err(InvalidView::Bounds)
        );
        assert_eq!(h, original);
        assert_eq!(rows, [[0x37; N]; 2]);
        assert_eq!(out, [0x5a; N]);
    }
    // Repeated middle/front/back removal through empty with wrapped heads.
    for head in 0..65 {
        let mut rows: Vec<[u8; N]> = (0..65).map(|p| [p as u8; N]).collect();
        let mut h = [65, 1234, head, 65];
        let mut reference: VecDeque<_> =
            (0..65).map(|i| rows[((head + i) % 65) as usize]).collect();
        let mut turn = 0;
        while !reference.is_empty() {
            let i = match turn % 3 {
                0 => 0,
                1 => reference.len() - 1,
                _ => reference.len() / 2,
            };
            let mut out = [0; N];
            assert_eq!(remove(&mut h, &mut rows, i as u64, &mut out), Ok(true));
            assert_eq!(out, reference.remove(i).unwrap());
            for (j, row) in reference.iter().enumerate() {
                assert_eq!(&rows[(h[2] as usize + j) % 65], row);
            }
            turn += 1;
            cases += 1;
        }
    }
    cases
}

fn main() {
    let a = exercise(recovery::remove_validator, 24, &(1u64 << 63).to_le_bytes());
    let b = exercise(recovery::remove_timestamp, 44, &[2]);
    println!("validator cases={a}; timestamp cases={b}; total={}", a + b);
    println!("physical bytes, output bytes, header, guards, miss precedence, transactional bounds, repeated removals: passed");
}
