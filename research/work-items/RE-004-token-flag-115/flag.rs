#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod map;
use map::L1Map;

#[repr(C)]
pub struct Meta {
    opaque: [u8; 0x2e8],
    flags: L1Map<usize, bool>,
}

#[inline(never)]
pub fn is_clear(m: &Meta, key: usize) -> bool {
    let flag = match &m.flags {
        L1Map::Small(rows) => rows
            .binary_search_by(|(k, _)| k.cmp(&key))
            .ok()
            .and_then(|i| rows.get(i))
            .map(|v| &v.1),
        L1Map::Large(tree) => tree.get(&key),
    };
    flag.map_or(false, |f| !*f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn check(flags: L1Map<usize, bool>, len: usize) {
        let m = Meta { opaque: [0; 0x2e8], flags };
        for k in (0..=len * 2).chain([usize::MAX]) {
            assert_eq!(is_clear(&m, k), k < len * 2 && k % 4 == 0);
        }
    }

    #[test]
    fn ring() {
        assert_eq!(std::mem::offset_of!(Meta, flags), 0x2e8);
        for len in [0, 1, 2, 31, 63, 64] {
            for head in 0usize..64 {
                let mut rows = VecDeque::with_capacity(64);
                rows.extend((0..head).map(|_| (0, true)));
                for _ in 0..head {
                    rows.pop_front();
                }
                rows.extend((0..len).map(|i| (2 * i, i % 2 != 0)));
                assert_eq!(rows.as_slices().1.len(), (head + len).saturating_sub(64usize));
                check(L1Map::Small(rows), len);
            }
        }
    }

    #[test]
    fn tree() {
        for len in [0, 1, 11, 12, 64, 256] {
            check(L1Map::Large((0..len).map(|i| (2 * i, i % 2 != 0)).collect()), len);
        }
    }

    #[test]
    fn last_key() {
        for flag in [true, false] {
            let row = [(usize::MAX, flag)];
            for flags in [L1Map::Small(row.into()), L1Map::Large(row.into())] {
                let m = Meta { opaque: [0; 0x2e8], flags };
                assert_eq!(is_clear(&m, usize::MAX), !flag);
                assert!(!is_clear(&m, 0));
            }
        }
    }
}
