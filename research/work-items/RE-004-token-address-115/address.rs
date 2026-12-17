#![forbid(unsafe_code)]
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path = "../../../src/node115-base/src/l1_map.rs"]
pub mod map;
use map::L1Map;
use std::collections::VecDeque;

type Address = [u8; 20];
type Row = (Address, (usize, u8));
type Index = L1Map<Address, (usize, u8)>;

#[repr(C)]
pub struct Token {
    prefix: [u8; 300],
    linked: Option<(Address, u8)>,
    suffix: [u8; 22],
}

#[repr(C)]
pub struct Meta {
    prefix: [usize; 3],
    tokens: Vec<Token>,
}

#[inline(never)]
pub fn by_address(m: &Meta) -> Index {
    build((0..m.tokens.len()).filter_map(|i| {
        m.tokens.get(i).unwrap().linked.map(|(addr, x)| (addr, (i, x)))
    }))
}

#[inline(always)]
fn build<T: Iterator<Item = Row>>(it: T) -> Index {
    let mut rows: Vec<Row> = it.collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    });
    finish(rows)
}

#[inline(always)]
fn finish(rows: Vec<Row>) -> Index {
    if rows.len() > 64 {
        L1Map::Large(rows.into_iter().collect())
    } else {
        let mut q = VecDeque::from(rows);
        q.shrink_to_fit();
        L1Map::Small(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(linked: Option<(Address, u8)>) -> Token {
        Token { prefix: [0; 300], linked, suffix: [0; 22] }
    }

    #[test]
    fn absent_and_duplicate() {
        assert_eq!(std::mem::size_of::<Token>(), 344);
        assert_eq!(std::mem::offset_of!(Token, linked), 300);
        assert_eq!(std::mem::size_of::<Row>(), 40);
        let key = [7; 20];
        let mut other = key;
        other[19] += 1;
        let m = Meta { prefix: [0; 3], tokens: vec![
            token(Some((key, 4))), token(None), token(Some((other, 0))),
            token(Some((key, 8))), token(Some((key, 255))),
        ] };
        let L1Map::Small(q) = by_address(&m) else { panic!() };
        assert_eq!(q, [(key, (4, 255)), (other, (2, 0))]);
    }

    #[test]
    fn boundaries() {
        for n in [0u8, 1, 2, 20, 21, 64, 65, 96] {
            let tokens: Vec<_> = (0..n).rev().map(|k| token(Some(([k; 20], k)))).collect();
            let mut m = Meta { prefix: [0; 3], tokens };
            let index = by_address(&m);
            assert_eq!(index.is_large(), n > 64);
            for k in 0..n {
                assert_eq!(index.get(&[k; 20]), Some(&((n - 1 - k) as usize, k)));
            }
            if n > 0 {
                m.tokens.push(token(Some(([0; 20], 255))));
                let with_dup = by_address(&m);
                assert_eq!(with_dup.is_large(), n > 64);
                assert_eq!(with_dup.get(&[0; 20]), Some(&(n as usize, 255)));
            }
        }
    }
}

// Keep the entry reachable for the separate ThinLTO helper comparison.
#[cfg(thin_probe)]
fn main() {
    std::hint::black_box(by_address as *const ());
}
