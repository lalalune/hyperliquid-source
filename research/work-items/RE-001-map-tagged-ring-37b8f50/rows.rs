#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod l1;
use l1::L1Map;
use std::hint::black_box;
#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
enum Code {
    A,
    B,
    C,
}
#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    One(bool),
    Two(u64, Code),
}
#[repr(C)]
#[derive(serde::Deserialize)]
struct Value {
    first: L1Map<[u8; 20], [u64; 3]>,
    extra: [u64; 3],
}
type Map = L1Map<Key, Value>;
const _: () = {
    assert!(std::mem::size_of::<([u8; 20], [u64; 3])>() == 48);
    assert!(std::mem::size_of::<(Key, Value)>() == 72);
    assert!(std::mem::offset_of!((Key, Value), 1) == 16);
};
pub fn exercise_all(s: &str) {
    black_box(consume as fn(_, _));
    let _ = black_box(rmp_serde::from_slice::<Map>(s.as_bytes()));
    let _ = black_box(serde_json::from_str::<Map>(s));
}
#[inline(never)]
fn consume(map: std::collections::BTreeMap<[u8; 20], [u64; 3]>, visit: fn(([u8; 20], [u64; 3]))) {
    for item in map {
        visit(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: u64) -> (Key, Value) {
        let first = L1Map::from_unique_rows(vec![([0; 20], [n; 3])]).unwrap();
        (
            Key::Two(n, Code::B),
            Value {
                first,
                extra: [n; 3],
            },
        )
    }

    #[test]
    fn binary_sequence_and_invalid_element() {
        // MessagePack bin8 dispatches to the byte iterator. A byte cannot denote a pair.
        assert!(rmp_serde::from_slice::<Map>(&[0xc4, 0]).is_ok());
        for byte in [0, 1, 255] {
            assert!(rmp_serde::from_slice::<Map>(&[0xc4, 1, byte]).is_err());
        }
        assert!(rmp_serde::from_slice::<Map>(&[0xc4, 1]).is_err());
    }

    #[test]
    fn sorted_and_duplicate_rows() {
        for len in [0, 1, 64, 65, 14563, 14564] {
            let mut v: Vec<_> = (0..len).rev().map(row).collect();
            assert!(Map::from_unique_rows((0..len).rev().map(row).collect()).is_some());
            v.extend([row(len), row(len)]);
            assert!(Map::from_unique_rows(v).is_none());
        }
    }
}
