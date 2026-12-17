#![forbid(unsafe_code)]
use std::collections::{btree_map, vec_deque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Account = [u8; 20];
enum Amounts {
    Small(vec_deque::IntoIter<(Account, f64)>),
    Large(btree_map::IntoIter<Account, f64>),
}

fn consume(mut amounts: Amounts) {
    while let Some(row) = match &mut amounts {
        Amounts::Small(rows) => rows.next(),
        Amounts::Large(rows) => rows.next(),
    } {
        black_box(row);
    }
}

fn main() {
    black_box(spot as fn(&Rows) -> Balances<'_>);
    black_box(Amounts::Small);
    black_box(Amounts::Large);
    black_box(consume as fn(Amounts));
    black_box(std::mem::drop::<Amounts> as fn(Amounts));
}

#[allow(dead_code)]
#[path = "../../../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
type Rows = l1_map::L1Map<u32, [u64; 4]>;

#[allow(dead_code)]
struct Balances<'a>(l1_map::Iter<'a, u32, [u64; 4]>);

#[inline(never)]
fn spot(rows: &Rows) -> Balances<'_> {
    Balances(match rows {
        Rows::Small(ring) => l1_map::Iter::Small(ring.iter()),
        Rows::Large(tree) => l1_map::Iter::Large(tree.iter()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn caller_layout_and_zero_balance_scan() {
        // 0x44ad7ce advances by 40 and 0x44ad7e0 reads words at 32 and 16.
        assert_eq!(size_of::<(u32, [u64; 4])>(), 40);
        assert_eq!(size_of::<Balances>(), 72);
        let mut ring = VecDeque::with_capacity(4);
        for i in 0..4 {
            ring.push_back((i, [1, 0, 1, 0]));
        }
        ring.pop_front();
        ring.push_back((4, [0, 0, 0, 2]));
        assert!(!ring.as_slices().1.is_empty());
        let tree = ring.iter().copied().collect();
        for rows in [Rows::Small(ring), Rows::Large(tree)] {
            let mut view = spot(&rows).0;
            assert_eq!(view.find(|(_, v)| v[1] | v[3] != 0).unwrap().0, &4);
            assert_eq!(view.next(), None);
        }
        assert_eq!(spot(&Rows::new()).0.next(), None);
    }

    #[test]
    fn partially_consumed_amounts() {
        // The small-arm deallocation at 0x44e46fc scales capacity by 32.
        assert_eq!(size_of::<(Account, f64)>(), 32);
        for count in [0, 1, 128] {
            let rows = (0..count).map(|i| ([i; 20], f64::from(i)));
            let mut small = rows.clone().collect::<VecDeque<_>>().into_iter();
            let mut large = rows.collect::<BTreeMap<_, _>>().into_iter();
            assert_eq!(small.next(), large.next());
            drop(Amounts::Small(small));
            drop(Amounts::Large(large));
        }
    }
}
