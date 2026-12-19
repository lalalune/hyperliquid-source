// MIT. Search over a layout model of the two byte-string variants.
// Other equal-rank payload orders are outside this bounded reconstruction.
use std::{cmp::Ordering, collections::VecDeque};

#[repr(C)]
pub struct Key {
    tag: u64,
    bytes: Vec<u8>,
    flag: bool,
    tail: [u8; 143],
}
pub struct Value(pub [u64; 16]);

const FIRST: u64 = (1 << 63) + 13;
fn rank(tag: u64) -> u64 {
    tag.checked_sub(FIRST).unwrap_or(5)
}

#[inline(never)]
fn compare(query: &Key, stored: &Key) -> Ordering {
    let left = rank(stored.tag);
    let order = left.cmp(&rank(query.tag));
    if order != Ordering::Equal {
        return order;
    }
    assert!(matches!(left, 3 | 4), "unsupported equal rank");
    stored
        .bytes
        .cmp(&query.bytes)
        .then_with(|| stored.flag.cmp(&query.flag))
}

#[unsafe(no_mangle)]
pub fn search(rows: &VecDeque<(Key, Value)>, key: &Key) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| compare(key, k))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(tag: u64, bytes: &[u8], flag: bool) -> Key {
        Key {
            tag: FIRST + tag,
            bytes: bytes.to_vec(),
            flag,
            tail: [0; 143],
        }
    }

    #[test]
    fn geometry_and_rank_boundary() {
        assert_eq!(size_of::<Key>(), 176);
        assert_eq!(size_of::<(Key, Value)>(), 304);
        assert_eq!(std::mem::offset_of!((Key, Value), 1), 176);
        assert_eq!(std::mem::offset_of!(Key, bytes), 8);
        assert_eq!(std::mem::offset_of!(Key, flag), 32);
        assert_eq!(
            [0, FIRST - 1, FIRST, FIRST + 4, FIRST + 6].map(rank),
            [5, 5, 0, 4, 6]
        );
        assert_eq!(search(&VecDeque::new(), &item(3, b"", false)), Err(0));
    }

    #[test]
    fn wrapped_search_and_insertion_sites() {
        let mut rows = VecDeque::with_capacity(8);
        for _ in 0..6 {
            rows.push_back((item(3, b"", false), Value([0; 16])));
        }
        for (tag, b, flag) in [
            (3, &b"a"[..], false),
            (3, b"a", true),
            (3, b"aa", false),
            (3, b"b", false),
            (4, b"", false),
        ] {
            if rows.len() == rows.capacity() {
                rows.drain(..6);
            }
            rows.push_back((item(tag, b, flag), Value([0; 16])));
        }
        assert_eq!(rows.as_slices().1.len(), 3);
        for (i, (key, _)) in rows.iter().enumerate() {
            assert_eq!(search(&rows, key), Ok(i));
        }
        assert_eq!(search(&rows, &item(3, b"", false)), Err(0));
        assert_eq!(search(&rows, &item(3, b"aa", true)), Err(3));
        assert_eq!(search(&rows, &item(4, b"a", false)), Err(5));
    }
}
