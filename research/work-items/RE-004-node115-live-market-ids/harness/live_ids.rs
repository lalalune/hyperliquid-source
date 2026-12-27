//! Collect over a ring of ids with a filter that keeps nothing: it notes each id with a live market in another list.
//! Names are guesses. The collector has two callers in different modules, so it stays out of line.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod fill;
use std::hint::black_box;

pub mod rows {
    use maps::{Index, Ledger, Market, User, note, others, totals};
    use std::collections::VecDeque;

    pub struct Args<'a>(pub &'a Index, pub &'a Vec<Market>, pub &'a usize, pub &'a Ledger, pub &'a User);

    #[inline(always)]
    pub fn live<'a>(ids: &'a VecDeque<u64>, &Args(index, markets, pair, ledger, user): &Args<'a>, out: &'a mut Vec<u64>) -> impl Iterator<Item = u64> + 'a {
        ids.iter().copied().filter(move |id| {
            let id = *id;
            let Some(&at) = index.get(id) else { return false };
            if !markets.get(at).is_some_and(|market| market.tag != 2) {
                return false;
            }
            let (pair, ledger, user) = (*pair, ledger, *user);
            let balances = ledger.balances(&user);
            let [base, quote, ..] = *ledger.pair(pair);
            totals::<1>(&[base, quote], balances);
            note(out, id);
            false
        })
    }
    #[inline(never)]
    pub fn run(ids: &VecDeque<u64>, args: &Args, out: &mut Vec<u64>) -> Vec<u64> {
        live(ids, args, out).collect()
    }
    /// Other users of the filter and of the stand-ins. Context only, not node code.
    #[inline(never)]
    pub fn first(ids: &VecDeque<u64>, args: &Args, out: &mut Vec<u64>) -> Option<u64> {
        live(ids, args, out).next()
    }
    #[inline(never)]
    pub fn more(index: &Index, ledger: &Ledger, user: &User) -> u64 {
        others(index, ledger, user)
    }
}
pub mod far {
    use crate::rows::{Args, live};
    use std::collections::VecDeque;

    #[inline(never)]
    pub fn run(ids: &(u64, VecDeque<u64>), args: &Args, out: &mut Vec<u64>) -> (u64, Vec<u64>) {
        (ids.0, live(&ids.1, args, out).collect())
    }
}

fn main() {
    black_box(fill::keep());
    black_box(rows::run as *const ());
    black_box(far::run as *const ());
    black_box(rows::first as *const ());
    black_box(rows::more as *const ());
}

#[cfg(test)]
mod tests {
    use super::{far, rows, rows::Args};
    use maps::{BalanceMap, Balances, Entry, Index, Ledger, Market};
    use std::collections::VecDeque;

    fn index(list: &[(u64, usize)]) -> Index {
        Index { entries: list.iter().map(|&(key, value)| Entry { hash: 0, key, value }).collect::<Vec<_>>().into(), rest: [0; 5] }
    }
    fn markets(tags: &[u32]) -> Vec<Market> {
        tags.iter().map(|tag| Market { tag: *tag, rest: [0; 33] }).collect()
    }
    fn ledger(pairs: usize) -> Ledger {
        let balances = BalanceMap { rows: vec![([1; 20], Balances { words: [5; 10] })], rest: [0; 5] };
        Ledger { before: [0; 2], pairs: vec![[0, 1, 0, 0]; pairs].into(), between: [0; 105], balances }
    }
    #[test]
    fn sizes() {
        assert_eq!((size_of::<Index>(), size_of::<Market>()), (0x40, 0x110));
        assert_eq!(std::mem::offset_of!(Ledger, balances), 0x370);
    }
    #[test]
    fn live_ids_go_to_the_other_list_and_nothing_is_kept() {
        let (index, markets, ledger) = (index(&[(7, 0), (8, 1), (9, 2), (10, 3)]), markets(&[0, 2, 1]), ledger(1));
        // both halves of the ring are in use; 8 has the tag 2, 10 has no market, 11 is not in the index
        let mut ids = VecDeque::from([9, 10, 11, 7]);
        ids.push_front(8);
        ids.push_front(7);
        for user in [[1; 20], [2; 20]] {
            let (args, mut out) = (Args(&index, &markets, &0, &ledger, &user), vec![1]);
            assert!(rows::run(&ids, &args, &mut out).is_empty());
            assert_eq!(out, [1, 7, 9, 7]);
            assert!(far::run(&(0, ids.clone()), &args, &mut out).1.is_empty());
            assert_eq!(out, [1, 7, 9, 7, 7, 9, 7]);
        }
    }
    #[test]
    #[should_panic]
    fn unknown_pair() {
        let (index, markets, ledger) = (index(&[(7, 0)]), markets(&[0]), ledger(1));
        rows::run(&VecDeque::from([7]), &Args(&index, &markets, &1, &ledger, &[1; 20]), &mut vec![]);
    }
}
