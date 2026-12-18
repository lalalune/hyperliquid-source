#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod l1;
use l1::L1Map;
use std::collections::BTreeSet;
use std::hint::black_box;
type Address = [u8; 20];
#[repr(C)]
#[derive(serde::Deserialize)]
struct ValueA {
    extra: Option<u64>,
    map: L1Map<[u64; 2], Address>,
    set: BTreeSet<Address>,
}
#[repr(C)]
#[derive(serde::Deserialize)]
struct ValueB {
    first: L1Map<[u8; 32], ()>,
    second: L1Map<Address, ()>,
}
#[derive(serde::Deserialize, Ord, PartialOrd, PartialEq, Eq)]
struct KeyB(Address, u64);
type A = L1Map<u64, ValueA>;
type B = L1Map<KeyB, ValueB>;
const _: () = {
    assert!(std::mem::size_of::<(u64, ValueA)>() == 80);
    assert!(std::mem::offset_of!(KeyB, 0) == 8);
    assert!(std::mem::size_of::<(KeyB, ValueB)>() == 96);
};
#[inline(never)]
fn consume<T: IntoIterator>(v: T, f: fn(T::Item)) {
    for i in v {
        f(i)
    }
}
pub fn exercise_all(s: &str) {
    black_box(consume::<std::collections::BTreeMap<[u64; 2], Address>> as fn(_, _));
    black_box(consume::<std::collections::BTreeMap<Address, ()>> as fn(_, _));
    black_box(consume::<std::collections::BTreeMap<[u8; 32], ()>> as fn(_, _));
    black_box(batch::append::<(KeyB, ValueB)> as fn(_, _));
    black_box(batch::append::<(u64, ValueA)> as fn(_, _));
    black_box(batch::append::<(u64, ValueB)> as fn(_, _));
    black_box(batch::append::<(u32, ValueA)> as fn(_, _));
    black_box(consume::<BTreeSet<Address>> as fn(_, _));
    let _ = black_box(serde_json::from_str::<A>(s));
    let _ = black_box(rmp_serde::from_slice::<A>(s.as_bytes()));
    let _ = black_box(serde_json::from_str::<B>(s));
    let _ = black_box(rmp_serde::from_slice::<B>(s.as_bytes()));
}
pub mod batch {
    pub fn append<T>(rows: &mut Vec<T>, row: T) {
        rows.push(row);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strides_and_preallocation() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!((u64, ValueA), 1), 8);
        assert_eq!(offset_of!((KeyB, ValueB), 1), 32);
        assert_eq!(offset_of!(ValueA, map), 16);
        assert_eq!(offset_of!(ValueA, set), 48);
        assert_eq!(offset_of!(ValueB, second), 32);
        assert_eq!(1048576 / size_of::<(u64, ValueA)>(), 0x3333);
        assert_eq!(1048576 / size_of::<(KeyB, ValueB)>(), 0x2aaa);
    }

    #[test]
    fn distinct_and_duplicate_rows() {
        let a = |n: u64| format!("[{n},[null,[],[]]]");
        let b = |addr: u8, n: u64| format!("[[[{addr},{}],{n}],[[],[]]]", "0,".repeat(18) + "0");
        let parse_a = |s: &str| serde_json::from_str::<A>(s);
        let parse_b = |s: &str| serde_json::from_str::<B>(s);
        assert!(parse_a("[]").is_ok() && parse_b("[]").is_ok());
        assert!(parse_a(&format!("[{},{}]", a(u64::MAX), a(0))).is_ok());
        assert!(parse_b(&format!("[{},{},{}]", b(1, 0), b(0, 1), b(0, 0))).is_ok());
        for n in [0, u64::MAX] {
            let ra = a(n);
            let rb = b(255, n);
            assert!(parse_a(&format!("[{ra},{ra}]"))
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate key"));
            assert!(parse_b(&format!("[{rb},{rb}]"))
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate key"));
            assert!(parse_a(&format!("[{ra},[1]]")).is_err());
            assert!(parse_b(&format!("[{rb},null]")).is_err());
        }
    }

    #[test]
    fn messagepack_boundaries() {
        for bytes in [&[0x90][..], &[0xc4, 0]] {
            assert!(rmp_serde::from_slice::<A>(bytes).is_ok());
            assert!(rmp_serde::from_slice::<B>(bytes).is_ok());
        }
        for bytes in [&[0x91][..], &[0xc4, 1, 255], &[0xc4, 1], &[0xc1]] {
            assert!(rmp_serde::from_slice::<A>(bytes).is_err());
            assert!(rmp_serde::from_slice::<B>(bytes).is_err());
        }
        let row_a = [0x92, 1, 0x93, 0xc0, 0x90, 0x90];
        let mut row_b = vec![0x92, 0x92, 0xdc, 0, 20];
        row_b.extend([0; 20]);
        row_b.extend([1, 0x92, 0x90, 0x90]);
        for (row, read) in [
            (
                row_a.as_slice(),
                (|s: &[u8]| rmp_serde::from_slice::<A>(s).is_ok()) as fn(&[u8]) -> bool,
            ),
            (row_b.as_slice(), |s: &[u8]| {
                rmp_serde::from_slice::<B>(s).is_ok()
            }),
        ] {
            assert!(read(&[&[0x91], row].concat()));
            assert!(!read(&[&[0x92], row, row].concat()));
            assert!(!read(&[&[0x92], row, &[0xc1]].concat()));
        }
    }
}
