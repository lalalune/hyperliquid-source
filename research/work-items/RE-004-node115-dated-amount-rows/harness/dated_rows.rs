//! Dated token amounts of a map from user to amount and time. Names are guesses.
//! The collector has two callers in different modules, so it stays out of line.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod fill;
use std::hint::black_box;

pub mod rows {
    use maps::{Address, DatedAmount, DatedWei, Exchange, Map};

    #[inline(always)]
    pub fn dated<'a>(held: &'a Map<Address, DatedWei>, token: &'a u64, exchange: &'a Exchange) -> impl Iterator<Item = DatedAmount> + 'a {
        held.iter().map(move |(user, wei)| wei.row(*user, *token, exchange))
    }
    #[inline(never)]
    pub fn run(held: &Map<Address, DatedWei>, token: &u64, exchange: &Exchange) -> Vec<DatedAmount> {
        dated(held, token, exchange).collect()
    }
    /// Another user of the map iterator. Context only, not node code.
    pub fn total(held: &Map<Address, DatedWei>) -> u64 {
        let mut sum = 0;
        for (_, row) in held.iter() {
            sum += row.wei;
        }
        sum
    }
}
pub mod far {
    use crate::rows::dated;
    use maps::{Address, DatedAmount, DatedWei, Exchange, Map};

    #[inline(never)]
    pub fn run(held: &(u64, Map<Address, DatedWei>), token: &u64, exchange: &Exchange) -> (u64, Vec<DatedAmount>) {
        (held.0, dated(&held.1, token, exchange).collect())
    }
}

fn main() {
    black_box(fill::keep());
    black_box(rows::run as *const ());
    black_box(far::run as *const ());
    black_box(rows::total as *const ());
}

#[cfg(test)]
mod tests {
    use super::{far, rows};
    use maps::{DatedAmount, DatedWei, Exchange, Map, SpotMeta, Token};

    fn exchange(decimals: &[u8]) -> Exchange {
        let token = |d: &u8| Token { before: [0; 0x49], wei_decimals: *d, after: [0; 0x158 - 0x4a] };
        let spot = SpotMeta { before: [0; 3], token_infos: decimals.iter().map(token).collect(), between: [0; 3], classes: [0; 4] };
        Exchange { before: [0; 18], spot }
    }
    fn at(wei: u64, millis: i64) -> DatedWei {
        DatedWei { wei, date: chrono::DateTime::from_timestamp_millis(millis).unwrap().naive_utc() }
    }
    fn plain(rows: Vec<DatedAmount>) -> Vec<(f64, u64, [u8; 20])> {
        rows.into_iter().map(|r| (r.amount, r.millis, r.user)).collect()
    }
    #[test]
    fn sizes() {
        assert_eq!((size_of::<Token>(), size_of::<DatedWei>(), size_of::<DatedAmount>()), (0x158, 0x18, 0x28));
        assert_eq!(std::mem::offset_of!(Exchange, spot), 0x90);
    }
    #[test]
    fn ring_and_tree_give_the_same_rows_in_key_order() {
        let exchange = exchange(&[0, 2]);
        let list = [([1; 20], at(150, 1_700_000_000_123)), ([2; 20], at(7, 951_782_400_000))];
        let want = vec![(1.5, 1_700_000_000_123, [1; 20]), (0.07, 951_782_400_000, [2; 20])];
        assert_eq!(plain(rows::run(&Map::Ring(list.into()), &1, &exchange)), want);
        assert_eq!(plain(far::run(&(1, Map::Tree(list.into())), &1, &exchange).1), want);
    }
    #[test]
    fn times_before_the_epoch_are_zero() {
        let list = [([1; 20], at(1, -1)), ([2; 20], at(1, -62_200_000_000_000))];
        let got = plain(rows::run(&Map::Ring(list.into()), &0, &exchange(&[0])));
        assert_eq!(got, [(1.0, 0, [1; 20]), (1.0, 0, [2; 20])]);
    }
    #[test]
    fn no_rows() {
        assert!(rows::run(&Map::Ring([].into()), &0, &exchange(&[])).is_empty());
    }
    #[test]
    #[should_panic]
    fn unknown_token() {
        rows::run(&Map::Ring([([1; 20], at(1, 0))].into()), &1, &exchange(&[0]));
    }
}
