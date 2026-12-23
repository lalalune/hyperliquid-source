// MIT. Decode the original RE-008 new-day and user-window fixtures in their
// recorded format. Only rows with an actual cutoff exercised these splits.
use super::*;

type Map = L1Map<i32, Value>;

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

fn rows(m: &Map) -> Vec<Row> {
    match m {
        Map::Ring(q) => q.iter().copied().collect(),
        Map::Tree(t) => t.iter().map(|(&k, &v)| (k, v)).collect(),
    }
}

fn ring(head: usize, cap: usize, entries: &[Row]) -> Map {
    let mut q = VecDeque::with_capacity(cap);
    for _ in 0..head {
        q.push_back((0, (0, 0)));
        q.pop_front();
    }
    q.extend(entries.iter().copied());
    assert_eq!(q.capacity(), cap);
    assert_eq!(q.as_slices().0.len(), (cap - head).min(entries.len()));
    Map::Ring(q)
}

fn decode(field: &str) -> Map {
    let f: Vec<_> = field.split_whitespace().collect();
    let input = f.last().unwrap();
    let entries: Vec<Row> = input
        .split(',')
        .filter(|&e| e != "-")
        .map(|e| {
            let (key, value) = e.split_once('=').unwrap();
            let v = hex(value);
            (hex(key) as u32 as i32, (v, v ^ 0xffff))
        })
        .collect();
    match f.as_slice() {
        ["t", _] => Map::Tree(entries.into_iter().collect()),
        ["r", head, cap, _] | [head, cap, _] => {
            ring(head.parse().unwrap(), cap.parse().unwrap(), &entries)
        }
        _ => panic!("bad fixture field {field}"),
    }
}

fn check_map(input: &str, expected: &str, bound: i32) {
    let mut m = decode(input);
    let before = rows(&m);
    let suffix = m.split_off(&bound);
    let want = decode(expected);
    assert_eq!(rows(&suffix), rows(&want));
    assert_eq!([rows(&m), rows(&suffix)].concat(), before);
    match (suffix, want) {
        (Map::Tree(_), Map::Tree(_)) => {}
        (Map::Ring(q), Map::Ring(expected)) => {
            assert_eq!(q.capacity(), expected.capacity());
            assert_eq!(q.as_slices(), expected.as_slices());
        }
        _ => panic!("wrong output representation"),
    }
}

#[test]
fn replay_retained_windows() {
    for (name, groups, expected) in [("user_windows", 4, (31, 141)), ("new_day", 2, (49, 98))] {
        let path = format!("src/exchange/tests/data/begin_block_{name}_115.tsv");
        let mut counts = (0, 0);
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let f: Vec<_> = line.split('\t').collect();
            if f[7] == "-" {
                continue;
            }
            counts.0 += 1;
            for col in 3..3 + groups {
                let (src, dst) = (f[col], f[col + 6]);
                if src == "-" {
                    assert_eq!(dst, "-");
                    continue;
                }
                let before = src.split('|').collect::<Vec<_>>();
                let after = dst.split('|').collect::<Vec<_>>();
                assert_eq!(before.len(), after.len());
                for (input, output) in before.into_iter().zip(after) {
                    check_map(input, output, hex(f[7]) as u32 as i32);
                    counts.1 += 1;
                }
            }
        }
        assert_eq!(counts, expected);
    }
}

#[test]
fn signed_bounds_in_both_slices() {
    assert_eq!(
        (size_of::<Map>(), size_of::<Row>(), align_of::<Row>()),
        (32, 24, 8)
    );
    assert_eq!(
        (std::mem::offset_of!(Row, 0), std::mem::offset_of!(Row, 1)),
        (0, 8)
    );
    let keys = [i32::MIN, -8, -1, 0, 0, 3, 15, i32::MAX];
    let data: Vec<Row> = keys
        .iter()
        .enumerate()
        .map(|(i, &k)| (k, (i as u64, !i as u64)))
        .collect();
    for cap in [8, 11, 19] {
        for head in 0..cap {
            for key in [
                i32::MIN,
                i32::MIN + 1,
                -8,
                -7,
                -1,
                0,
                1,
                3,
                14,
                15,
                16,
                i32::MAX,
            ] {
                let mut m = ring(head, cap, &data);
                let cut = keys.iter().filter(|&&k| k < key).count();
                let upper = m.split_off(&key);
                assert_eq!(rows(&m), data[..cut]);
                assert_eq!(rows(&upper), data[cut..]);
                let (Map::Ring(left), Map::Ring(right)) = (m, upper) else {
                    panic!()
                };
                assert_eq!(left.capacity(), cap);
                assert_eq!(right.capacity(), right.len());
                assert!(right.as_slices().1.is_empty());
            }
        }
    }
}

#[test]
fn independently_demote_both_sides() {
    for lo in [0, 1, 30, 31, 32, 33, 64, 700] {
        for hi in [0, 1, 30, 31, 32, 33, 64, 700] {
            let data: Vec<Row> = (-lo..hi).map(|k| (k, (k as u64, (!k) as u64))).collect();
            let mut m = Map::Tree(data.iter().copied().collect());
            let r = m.split_off(&0);
            assert_eq!(rows(&m), data[..lo as usize]);
            assert_eq!(rows(&r), data[lo as usize..]);
            for (count, part) in [(lo, m), (hi, r)] {
                assert_eq!(matches!(part, Map::Tree(_)), count >= 32);
                if let Map::Ring(q) = part {
                    assert_eq!(q.capacity(), q.len());
                    assert!(q.as_slices().1.is_empty());
                }
            }
        }
    }
}
