//! Token and total amount for each token of a map. Names are guesses.
//! The collector has two callers in different modules, so it stays out of line.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod fill;
use std::hint::black_box;

pub mod near {
    use maps::{Address, Exchange, Pair, Wei};
    use std::hint::black_box;

    /// Stand-in for 0x2c622f0, two sums over the balances of a user. The body is not node code.
    #[inline(never)]
    pub fn wei_pair(exchange: &Exchange, user: &Address, token: u64, flag: bool, x: &u64, y: &u64) -> Pair {
        if black_box(false) {
            panic!()
        }
        black_box((exchange as *const Exchange, user, flag));
        Pair { first: Wei(black_box(*x)), second: Wei(black_box(*y + token)) }
    }
}
pub mod rows {
    use crate::near::wei_pair;
    use maps::{Address, Exchange, Map};

    /// Stand-in for a local of the closure that is dropped on unwinding and leaves no code behind.
    pub struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {}
    }

    pub type Rows = Map<u64, [u64; 22]>;
    pub struct Args<'a>(pub &'a Exchange, pub &'a Address, pub &'a u64, pub &'a u64, pub &'a Map<u64, u64>);

    #[inline(always)]
    pub fn totals<'a>(rows: &'a Rows, &Args(exchange, user, x, y, held): &Args<'a>) -> impl Iterator<Item = (u64, f64)> + 'a {
        rows.iter().map(move |(token, _)| {
            let _guard = Guard;
            let token = *token;
            let pair = wei_pair(exchange, &{ *user }, token, true, x, y);
            let held = held.wei(token);
            let total = pair.second() + held;
            (token, exchange.spot.human(token, total.0))
        })
    }
    #[inline(never)]
    pub fn run(rows: &Rows, args: &Args) -> Vec<(u64, f64)> {
        totals(rows, args).collect()
    }
    /// Another user of the map iterator. Context only, not node code.
    pub fn first_words(rows: &Rows) -> u64 {
        let mut sum = 0;
        for (_, row) in rows.iter() {
            sum += row[0];
        }
        sum
    }
}
pub mod far {
    use crate::rows::{Args, Rows, totals};

    #[inline(never)]
    pub fn run(rows: &(u64, Rows), args: &Args) -> (u64, Vec<(u64, f64)>) {
        (rows.0, totals(&rows.1, args).collect())
    }
}

fn main() {
    black_box(fill::keep());
    black_box(rows::run as *const ());
    black_box(far::run as *const ());
    black_box(rows::first_words as *const ());
}

#[cfg(test)]
mod tests {
    use super::{far, rows, rows::Args};
    use maps::{Exchange, Map, SpotMeta, Token};

    fn exchange(decimals: &[u8]) -> Exchange {
        let token = |d: &u8| Token { before: [0; 0x49], wei_decimals: *d, after: [0; 0x158 - 0x4a] };
        let spot = SpotMeta { before: [0; 3], token_infos: decimals.iter().map(token).collect(), between: [0; 3], classes: [0; 4] };
        Exchange { before: [0; 18], spot }
    }
    #[test]
    fn sizes() {
        assert_eq!((size_of::<Token>(), size_of::<(u64, [u64; 22])>()), (0x158, 0xb8));
        assert_eq!(std::mem::offset_of!(Exchange, spot) + std::mem::offset_of!(SpotMeta, classes), 0xd8);
    }
    #[test]
    fn ring_and_tree_give_the_same_rows_in_token_order() {
        let exchange = exchange(&[0, 2, 1]);
        let list = [(0, [0; 22]), (1, [0; 22]), (2, [0; 22])];
        // the stand-in gives 100 + token; token 1 has no entry in the second map
        let held = [(0, 5), (2, 8)];
        for held in [Map::Ring(held.into()), Map::Tree(held.into())] {
            let args = Args(&exchange, &[1; 20], &7, &100, &held);
            let want = [(0, 105.0), (1, 1.01), (2, 11.0)];
            assert_eq!(rows::run(&Map::Ring(list.into()), &args), want);
            assert_eq!(far::run(&(1, Map::Tree(list.into())), &args).1, want);
        }
    }
    #[test]
    fn the_sum_saturates() {
        let held = Map::Ring([(0, u64::MAX)].into());
        let got = rows::run(&Map::Ring([(0, [0; 22])].into()), &Args(&exchange(&[0]), &[1; 20], &0, &1, &held));
        assert_eq!(got, [(0, u64::MAX as f64)]);
    }
    #[test]
    fn no_rows() {
        let held = Map::Ring([].into());
        assert!(rows::run(&Map::Ring([].into()), &Args(&exchange(&[]), &[1; 20], &0, &0, &held)).is_empty());
    }
    #[test]
    #[should_panic]
    fn unknown_token() {
        let held = Map::Ring([].into());
        rows::run(&Map::Ring([(1, [0; 22])].into()), &Args(&exchange(&[0]), &[1; 20], &0, &0, &held));
    }
}
