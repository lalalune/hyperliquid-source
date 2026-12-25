mod book;
mod collection;
mod merge;
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};

fn projected(v: &PairRow) -> merge::Position {
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(&(v.leverage.mode as u32).to_le_bytes());
    header[4..].copy_from_slice(&v.leverage.words);
    merge::Position {
        header,
        size: v.size,
        adjustments: v.adjustments,
        value: v.extra,
        tail: v.tail,
    }
}

fn logical(a: &Account) -> collection::PositionBook {
    let rows = match &a.rows {
        L1Map::Small(q) => q.iter().map(|(k, v)| (*k as u64, projected(v))).collect(),
        L1Map::Large(m) => m.iter().map(|(k, v)| (*k as u64, projected(v))).collect(),
    };
    collection::PositionBook {
        rows,
        active: a.count,
    }
}

fn generate(n: usize, offset: usize, source: bool, tree: bool) -> Account {
    let edge = [i64::MIN, 0, -1, 1, i64::MAX, -40, 0, 17];
    let value = [u64::MAX, 0, 1, i64::MAX as u64, 5, 201, u64::MAX - 1, 13];
    let mut data = Vec::new();
    for i in offset..offset + n {
        let key = match i % 4 {
            0 => usize::MAX - i,
            1 => i,
            2 => (1 << 63) + i,
            _ => i + 10000,
        };
        let index = if source { (i / 8) % 8 } else { i % 8 };
        let seed = (i % 256) as u8 ^ if source { 0x5a } else { 0xe9 };
        data.push((
            key,
            PairRow {
                leverage: Header {
                    mode: if index % 2 == 0 {
                        MarginKind::Cross
                    } else {
                        MarginKind::Isolated
                    },
                    words: std::array::from_fn(|j| seed.wrapping_add(j as u8)),
                },
                size: edge[index],
                adjustments: std::array::from_fn(|j| edge[(index + 1 + j) % 8]),
                extra: value[index],
                tail: std::array::from_fn(|j| seed.wrapping_sub(j as u8)),
            },
        ))
    }
    let count = data.iter().filter(|(_, p)| p.size != 0).count() as u64;
    let rows = if tree || n > 64 {
        L1Map::Large(data.into_iter().collect())
    } else {
        data.sort_by_key(|(k, _)| *k);
        data.rotate_right(n / 2);
        let mut q = VecDeque::from(data.into_boxed_slice().into_vec());
        for _ in 0..n / 2 {
            let row = q.pop_front().unwrap();
            q.push_back(row)
        }
        if n > 1 {
            assert!(!q.as_slices().1.is_empty())
        }
        L1Map::Small(q)
    };
    Account { rows, count }
}

fn main() {
    interpreted();
    assert_eq!(size_of::<PairRow>(), 64);
    assert_eq!(size_of::<Option<PairRow>>(), 64);
    assert_eq!(offset_of!(PairRow, size), 16);
    assert_eq!(offset_of!(PairRow, extra), 48);
    assert_eq!(offset_of!(PairRow, tail), 56);
    assert_eq!(size_of::<(usize, PairRow)>(), 72);
    assert_eq!(size_of::<Account>(), 40);
    assert_eq!(offset_of!(Account, count), 32);
    let ns = [0, 1, 2, 31, 32, 33, 63, 64, 65, 128, 257];
    let mut runs = 0;
    let mut saturated = [0; 6];
    for n in ns {
        for m in ns {
            for offset in [0, n / 2, n] {
                for bits in 0..4 {
                    let dst = generate(n, 0, false, bits & 1 != 0);
                    let src = generate(m, offset, true, bits & 2 != 0);
                    for count in [0, 1, u64::MAX, dst.count] {
                        let mut want = logical(&dst);
                        want.active = count;
                        let expected = want.combine(logical(&src), |_, s| {
                            use merge::Saturation::*;
                            saturated[match s {
                                Value => 0,
                                GrossSize => 1,
                                Size => 2,
                                Adjustment(j) => 3 + j,
                            }] += 1;
                        });
                        for flag in [false, true] {
                            let a = Account {
                                rows: generate(n, 0, false, bits & 1 != 0).rows,
                                count,
                            };
                            let b = Account {
                                rows: generate(m, offset, true, bits & 2 != 0).rows,
                                count: if flag { u64::MAX } else { 0 },
                            };
                            let got = combine(a, b, flag);
                            assert_eq!(
                                logical(&got),
                                expected,
                                "n={n} m={m} off={offset} bits={bits} flag={flag}"
                            );
                            assert_eq!(
                                got.rows.is_large(),
                                (dst.rows.is_large() && (m == 0 || n >= 32))
                                    || expected.rows.len() > 64
                            );
                            if let L1Map::Small(q) = &got.rows {
                                assert!(q.iter().map(|x| x.0).is_sorted());
                                assert_eq!(q.len(), expected.rows.len());
                            }
                            runs += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(runs, 11616);
    assert!(saturated.iter().all(|n| *n > 0));
    println!(
        "merge {runs} count, flag, overlap and ring/tree cases, logical reference saturations {saturated:?}"
    );
}

// Compare all 72 bytes explicitly. No raw Rust memory or padding gets read.
fn interpreted() {
    use std::fmt::Write;
    use std::io::{self, BufRead};
    let mut cases = 0;
    for text in io::stdin().lock().lines() {
        let text = text.unwrap();
        let mut fields = text.split_whitespace();
        let mut next = || fields.next().unwrap().parse::<u64>().unwrap();
        let (n, m, off) = (next() as usize, next() as usize, next() as usize);
        let count = next();
        let flag = next() == 1;
        let active = next();
        let expected = fields.next().unwrap();
        assert!(fields.next().is_none());
        let mut a = generate(n, 0, false, false);
        let mut b = generate(m, off, true, false);
        a.count = count;
        b.count = if flag { u64::MAX } else { 0 };
        let result = combine(a, b, flag);
        assert_eq!(result.count, active, "{text}");
        let L1Map::Small(items) = result.rows else {
            panic!("deque converted")
        };
        let mut encoded = String::new();
        if items.is_empty() {
            encoded.push('-')
        }
        for (key, p) in items {
            let bytes = key
                .to_le_bytes()
                .into_iter()
                .chain((p.leverage.mode as u32).to_le_bytes())
                .chain(p.leverage.words)
                .chain(p.size.to_le_bytes())
                .chain(p.adjustments.into_iter().flat_map(i64::to_le_bytes))
                .chain(p.extra.to_le_bytes())
                .chain(p.tail);
            for byte in bytes {
                write!(&mut encoded, "{byte:02x}").unwrap();
            }
        }
        assert_eq!(encoded, expected, "{text}");
        cases += 1;
    }
    assert_eq!(cases, 384);
    println!("passed {cases} interpreted two-pass merges");
}
