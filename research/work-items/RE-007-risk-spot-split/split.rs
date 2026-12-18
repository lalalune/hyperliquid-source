use std::collections::{BTreeMap, VecDeque};
use std::mem::take;

pub enum Map<V> {
    Ring(VecDeque<(i32, V)>),
    Tree(BTreeMap<i32, V>),
}
impl<V> Map<V> {
    #[inline(always)]
    fn compact(&mut self) {
        if let Self::Tree(m) = self {
            if m.len() < 32 {
                let v: Vec<_> = take(m).into_iter().collect();
                *self = Self::Ring(v.into());
            }
        }
    }
    #[inline(always)]
    fn split_off(&mut self, k: &i32) -> Self {
        match self {
            Self::Ring(m) => {
                let at = m.partition_point(|(a, _)| a < k);
                Self::Ring(m.split_off(at))
            }
            Self::Tree(m) => {
                let mut r = Self::Tree(m.split_off(k));
                self.compact();
                r.compact();
                r
            }
        }
    }
}
#[unsafe(no_mangle)]
pub fn split(m: &mut Map<[u64; 2]>, k: &i32) -> Map<[u64; 2]> {
    m.split_off(k)
}
#[unsafe(no_mangle)]
pub fn split_b(m: &mut Map<(u64, u64)>, k: &i32) -> Map<(u64, u64)> {
    m.split_off(k)
}
fn main() {
    std::hint::black_box(split);
    std::hint::black_box(split_b);
}
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(test)]
mod tests {
    use super::*;
    fn rows(m: &Map<[u64; 2]>) -> Vec<(i32, [u64; 2])> {
        match m {
            Map::Ring(q) => q.iter().copied().collect(),
            Map::Tree(t) => t.iter().map(|(k, v)| (*k, *v)).collect(),
        }
    }

    #[test]
    fn wrapped() {
        let keys = [i32::MIN, -9, -3, 0, 3, 5, 8, i32::MAX];
        for head in 0..8 {
            for bound in [i32::MIN, -8, -3, -1, 0, 1, 5, 7, 8, 9, i32::MAX] {
                let mut q = VecDeque::with_capacity(8);
                for _ in 0..head {
                    q.push_back((0, [0, 0]));
                }
                for k in keys {
                    if q.len() == 8 {
                        q.pop_front();
                    }
                    q.push_back((k, [k as u64, 1]));
                }
                assert_eq!(q.as_slices().1.len(), head);
                let mut m = Map::Ring(q);
                let all = rows(&m);
                let r = split(&mut m, &bound);
                let cut = all.iter().filter(|x| x.0 < bound).count();
                assert_eq!(rows(&m), all[..cut]);
                assert_eq!(rows(&r), all[cut..]);
            }
        }
    }

    #[test]
    fn compact_both() {
        for left in [0, 1, 31, 32, 33, 64] {
            for right in [0, 1, 31, 32, 33, 64] {
                let mut m = Map::Tree((-left..right).map(|k| (k, [k as u64, 3])).collect());
                let all = rows(&m);
                let r = split(&mut m, &0);
                assert_eq!(matches!(m, Map::Tree(_)), left >= 32);
                assert_eq!(matches!(r, Map::Tree(_)), right >= 32);
                assert_eq!(rows(&m), all[..left as usize]);
                assert_eq!(rows(&r), all[left as usize..]);
            }
        }
    }

    #[test]
    fn replacement() {
        let mut m = Map::Tree(BTreeMap::from([(-1, (0, 1)), (0, (2, 3)), (1, (4, 5))]));
        m = split_b(&mut m, &0);
        let Map::Ring(q) = m else { panic!() };
        assert_eq!(q, [(0, (2, 3)), (1, (4, 5))]);
    }
}
