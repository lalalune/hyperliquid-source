// SPDX-License-Identifier: MIT
//! Differential replay of owned plan inputs observed at #115 0x3ddbe40.
use super::*;

fn key(id: u16) -> Key {
    let mut bytes = core::array::from_fn(|i| i as u8);
    bytes[0] = if id < 256 { 0x23 } else { 0xc7 };
    bytes[18..].copy_from_slice(&id.to_be_bytes());
    bytes
}

fn number(k: &Key) -> u16 {
    let id = u16::from_be_bytes([k[18], k[19]]);
    assert_eq!(k, &key(id));
    id
}

fn encode(r: Result<Prepared, Error>, default: Key, case: &str) -> String {
    match r {
        Ok(p) => {
            assert_eq!(p.default, default);
            let keys = p
                .liquidators
                .iter()
                .map(|k| number(k).to_string())
                .collect::<Vec<_>>();
            let promoted = matches!(p.by_asset, Map::Tree(_));
            let rows = p
                .by_asset
                .into_iter()
                .map(|(n, k)| format!("{n}:{}", number(&k)))
                .collect::<Vec<_>>();
            assert_eq!(promoted, rows.len() > 64, "{case}");
            format!("{}/{}", keys.join(","), rows.join(","))
        }
        Err(Error::RepeatedAsset(n)) => format!("25:{n}"),
        Err(Error::RepeatedDefault) => "26".into(),
        Err(_) => panic!("unexpected tag"),
    }
}

#[test]
fn differential() {
    let mut count = 0;
    for line in include_str!("vectors.tsv").lines().skip(1) {
        let v: Vec<_> = line.split('\t').collect();
        assert_eq!(v.len(), 18);
        let default = key(v[4].parse().unwrap());
        let rows: Vec<_> = v[17]
            .split(';')
            .filter(|g| *g != "empty")
            .map(|group| {
                let (k, values) = group.split_once('=').unwrap();
                let values: BTreeSet<u64> = values
                    .split(',')
                    .filter(|s| *s != "-")
                    .map(|s| s.parse().unwrap())
                    .collect();
                (key(k.parse().unwrap()), values)
            })
            .collect();
        assert!(rows.windows(2).all(|w| w[0].0 < w[1].0));
        let expected = match v[12] {
            "ok" | "62" => v[13].split_once('/').unwrap().1,
            err => {
                assert_eq!(v[13], "-");
                assert!(err == "26" || err.starts_with("25:"));
                err
            }
        };
        for mode in ["tree", "ring", "wrap"] {
            let map = if mode == "tree" {
                Map::Tree(rows.clone().into_iter().collect())
            } else {
                let mut deque = VecDeque::with_capacity(rows.len() + 2);
                let mut iter = rows.clone().into_iter();
                if mode == "wrap" {
                    if let Some(first) = iter.next() {
                        deque.push_front(first);
                    }
                }
                deque.extend(iter);
                assert_eq!(
                    !deque.as_slices().1.is_empty(),
                    mode == "wrap" && rows.len() > 1
                );
                Map::Ring(deque)
            };
            let actual = encode(prepare(default, map), default, v[0]);
            assert_eq!(actual, expected, "{} {mode}", v[0]);
            count += 1;
        }
    }
    assert_eq!(count, 486);
    println!("matched {count} Rust plan evaluations");
}
