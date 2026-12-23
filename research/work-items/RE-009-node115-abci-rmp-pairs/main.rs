use app::*;
use std::collections::VecDeque;
use std::hint::black_box;
fn main() {
    let _ = black_box(m2::w(&String::new()));
    let a = TimeTable {
        ntt: L1Map::Small(VecDeque::new()),
    };
    let b = StakingLinks {
        user_to_staking_link2: L1Map::Small(VecDeque::new()),
    };
    let _ = black_box((m1::w(&a), m2::w(&a), m1::w(&b), m2::w(&b)));
}

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn empty_and_wrapped() {
        for n in [0, 1, 15, 16] {
            let mut small = VecDeque::with_capacity(17);
            for i in 0..16 {
                small.push_back((i, BigVal([0; 18])));
            }
            for _ in 0..16 {
                small.pop_front();
            }
            for i in 0..n {
                small.push_back((i, BigVal([0; 18])));
            }
            if n == 16 {
                assert!(!small.as_slices().1.is_empty());
            }
            let tree: BTreeMap<_, _> = (0..n).map(|i| (i, BigVal([0; 18]))).collect();
            let a = TimeTable {
                ntt: L1Map::Small(small),
            };
            let b = TimeTable {
                ntt: L1Map::Large(tree),
            };
            let compact = m2::w(&a).unwrap();
            let named = m1::w(&b).unwrap();
            assert_eq!(compact, m2::w(&b).unwrap());
            assert_eq!(named, m1::w(&a).unwrap());
            assert_eq!(compact[0], 0x91);
            assert_eq!(&named[..5], b"\x81\xa3ntt");
            let header = if n < 16 { 1 } else { 3 };
            assert_eq!(&compact[1..1 + header], &named[5..5 + header]);
            if n < 16 {
                assert_eq!(compact[1], 0x90 + n as u8);
            } else {
                assert_eq!(&compact[1..5], &[0xdc, 0, 16, 0x92]);
            }
        }
    }

    #[test]
    fn link_header() {
        let b = StakingLinks {
            user_to_staking_link2: L1Map::Large(BTreeMap::new()),
        };
        assert_eq!(m1::w(&b).unwrap(), b"\x81\xb5user_to_staking_link2\x90");
        assert_eq!(m2::w(&b).unwrap(), [0x91, 0x90]);
    }
}
