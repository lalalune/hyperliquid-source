//! Independent local models of tie decisions. Tags denote drain positions.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row(&'static str, usize);

fn less(a: Row, b: Row) -> bool {
    let (x, y) = (a.0.as_bytes(), b.0.as_bytes());
    let n = x.len().min(y.len());
    x[..n].cmp(&y[..n]).then(x.len().cmp(&y.len())).is_lt()
}

fn pair(a: Row, b: Row) -> (Row, Row) {
    if less(b, a) {
        (b, a)
    } else {
        (a, b)
    }
}

// 0x4768230. Middle candidates in r14 and rbp before the last comparison.
fn four([a, b, c, d]: [Row; 4]) -> [Row; 4] {
    let (l, h) = pair(a, b);
    let (r, s) = pair(c, d);
    let lower = less(r, l);
    let upper = less(s, h);
    let x = if lower {
        l
    } else if upper {
        r
    } else {
        h
    };
    let y = if upper {
        s
    } else if lower {
        h
    } else {
        r
    };
    let (u, v) = pair(x, y);
    [if lower { r } else { l }, u, v, if upper { h } else { s }]
}

fn half(rows: &mut [Row], seed: usize) {
    if seed == 4 {
        let sorted = four(rows[..4].try_into().unwrap());
        rows[..4].copy_from_slice(&sorted);
    }
    for i in seed..rows.len() {
        let mut j = i;
        while j > 0 && less(rows[j], rows[j - 1]) {
            rows.swap(j, j - 1);
            j -= 1;
        }
    }
}

// Both 0x4769d30 (alternating ends) and 0x4786bc0 (one direction).
fn merge(left: &[Row], right: &[Row], alternating: bool) -> Vec<Row> {
    use std::collections::VecDeque;
    let (mut l, mut r) = (
        VecDeque::from(left.to_vec()),
        VecDeque::from(right.to_vec()),
    );
    let mut out = vec![left[0]; l.len() + r.len()];
    let (mut lo, mut hi) = (0, out.len());
    let mut back = !alternating && l.len() > r.len();
    while !l.is_empty() && !r.is_empty() {
        if back {
            hi -= 1;
            out[hi] = if less(*r.back().unwrap(), *l.back().unwrap()) {
                l.pop_back()
            } else {
                r.pop_back()
            }
            .unwrap();
        } else {
            out[lo] = if less(r[0], l[0]) {
                r.pop_front()
            } else {
                l.pop_front()
            }
            .unwrap();
            lo += 1;
        }
        back ^= alternating;
    }
    for (dst, row) in out[lo..hi].iter_mut().zip(l.into_iter().chain(r)) {
        *dst = row;
    }
    out
}

fn leaf(mut rows: Vec<Row>) -> Vec<Row> {
    let n = rows.len();
    let seed = if n >= 8 { 4 } else { 1 };
    let (left, right) = rows.split_at_mut(n / 2);
    half(left, seed);
    half(right, seed);
    merge(left, right, true)
}

// 0x476eb00 and 0x476ed90. The skipped pivot occupies its own scan position.
fn scatter(rows: &[Row], p: usize, inclusive: bool) -> (Vec<Row>, usize) {
    let mut tmp = rows.to_vec();
    let (mut lo, mut hi) = (0, tmp.len());
    for (i, &x) in rows.iter().enumerate() {
        let front = if i == p {
            inclusive
        } else if inclusive {
            !less(rows[p], x)
        } else {
            less(x, rows[p])
        };
        if front {
            tmp[lo] = x;
            lo += 1;
        } else {
            hi -= 1;
            tmp[hi] = x;
        }
    }
    assert_eq!(lo, hi);
    tmp[lo..].reverse();
    (tmp, lo)
}

fn fixture(n: usize) -> Vec<Row> {
    let keys = ["a:b:7", "a", "a\0", "aa", "é", "", "a:b:7", "z"];
    (0..n)
        .map(|i| Row(keys[(i * 5 + i / 9) % keys.len()], i))
        .collect()
}

fn oracle(mut rows: Vec<Row>) -> Vec<Row> {
    rows.sort_unstable_by_key(|x| (x.0, x.1));
    rows
}

#[test]
fn all_four_row_rank_patterns() {
    for code in 0..256 {
        let rows = std::array::from_fn(|i| Row(["", "a", "aa", "é"][(code >> (2 * i)) & 3], i));
        assert_eq!(four(rows).to_vec(), oracle(rows.to_vec()));
    }
}

#[test]
fn leaf_boundaries_and_first_large_report() {
    for n in 2..=32 {
        let rows = fixture(n);
        assert_eq!(leaf(rows.clone()), oracle(rows));
    }
    // At 21 the initial run is too short for ceil(21/2), so one leaf.
    let rows = fixture(21);
    let ties = |v: &[Row]| {
        v.iter()
            .filter(|x| x.0 == "a:b:7")
            .map(|x| x.1)
            .collect::<Vec<_>>()
    };
    let ids = ties(&leaf(rows));
    println!("21 rows, a:b:7 drain indices {ids:?}");
    assert_eq!(ids, [0, 6, 8, 9, 11, 17, 20]);
}

#[test]
fn both_buffered_merge_directions() {
    for (n, mid) in [(64, 32), (65, 32), (65, 33), (86, 55), (4097, 1000)] {
        let rows = fixture(n);
        let l = oracle(rows[..mid].to_vec());
        let r = oracle(rows[mid..].to_vec());
        assert_eq!(merge(&l, &r, false), oracle(rows));
    }
}

#[test]
fn every_pivot_and_both_partition_predicates() {
    for n in [33, 63, 64, 65, 85, 86, 127] {
        for rows in [fixture(n), (0..n).map(|i| Row("same", i)).collect()] {
            for p in 0..n {
                for inclusive in [false, true] {
                    let (result, cut) = scatter(&rows, p, inclusive);
                    let (mut a, b): (Vec<_>, Vec<_>) = rows.iter().copied().partition(|x| {
                        if inclusive {
                            x.0 <= rows[p].0
                        } else {
                            x.0 < rows[p].0
                        }
                    });
                    assert_eq!(cut, a.len());
                    a.extend(b);
                    assert_eq!(result, a);
                }
            }
        }
    }
}
