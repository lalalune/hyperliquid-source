#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod l1;
use l1::L1Map;
use std::hint::black_box;

type Key = [u8; 32];
#[repr(C)]
#[derive(serde::Deserialize)]
pub struct Row {
    first: String,
    second: String,
    nested: L1Map<[u64; 2], [u8; 20]>,
    tail: [u64; 6],
}

const _: () = {
    assert!(std::mem::size_of::<(Key, Row)>() == 160);
    assert!(std::mem::offset_of!(Row, nested) == 48);
    assert!(std::mem::size_of::<([u64; 2], [u8; 20])>() == 40);
};

pub fn discard_vec(v: Vec<(Key, Row)>) {
    drop(v)
}
pub fn discard_row(row: Row) {
    drop(row)
}
pub fn discard_pair(row: (Key, Row)) {
    drop(row)
}
pub fn exercise_all(s: &str) {
    black_box(discard_vec as fn(_));
    black_box(discard_row as fn(_));
    black_box(discard_pair as fn(_));
    black_box(batch::append::<(Key, Row)> as fn(_, _));
    black_box(batch::append::<(u64, Row)> as fn(_, _));
    black_box(consume as fn(_, _));
    let _ = black_box(rmp_serde::from_slice::<L1Map<Key, Row>>(s.as_bytes()));
}
pub mod batch {
    pub fn append<T>(rows: &mut Vec<T>, row: T) {
        rows.push(row);
    }
}
#[inline(never)]
fn consume(map: std::collections::BTreeMap<[u64; 2], [u8; 20]>, f: fn(([u64; 2], [u8; 20]))) {
    for i in map {
        f(i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    type Wide = L1Map<Key, Row>;

    #[test]
    fn layout_and_bin_dispatch() {
        assert_eq!(std::mem::offset_of!((Key, Row), 1), 32);
        assert_eq!(1048576 / std::mem::size_of::<(Key, Row)>(), 0x1999);
        for bytes in [&[0x90][..], &[0xc4, 0]] {
            assert!(rmp_serde::from_slice::<Wide>(bytes).is_ok());
        }
        for bytes in [&[0x91][..], &[0xc4, 1, 255], &[0xc4, 1], &[0xc1]] {
            assert!(rmp_serde::from_slice::<Wide>(bytes).is_err());
        }
    }

    #[test]
    fn duplicate_and_invalid_after_one() {
        let mut row = vec![0x92, 0xdc, 0, 32];
        row.extend([0; 32]);
        row.extend([0x94, 0xa1, b'a', 0xa1, b'b', 0x90, 0x96, 1, 2, 3, 4, 5, 6]);
        let read = |s: &[u8]| rmp_serde::from_slice::<Wide>(s);
        assert!(read(&[&[0x91][..], &row].concat()).is_ok());
        assert!(read(&[&[0x92][..], &row, &row].concat())
            .err()
            .unwrap()
            .to_string()
            .contains("duplicate key"));
        assert!(read(&[&[0x92][..], &row, &[0xc1]].concat()).is_err());
        let mut other = row.clone();
        other[35] = 1;
        assert!(read(&[&[0x92][..], &other, &row].concat()).is_ok());
    }
}
