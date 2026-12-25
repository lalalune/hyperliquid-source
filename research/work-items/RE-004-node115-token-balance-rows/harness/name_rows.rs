//! Named token amounts of a map from token to wei. Names are guesses.
//! The collector has two callers in different modules, so it stays out of line.
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod fill;
use std::hint::black_box;

pub mod rows {
    use maps::{Map, SpotMeta};

    pub struct NamedAmount {
        pub name: String,
        pub token: u64,
        pub amount: f64,
    }
    #[inline(always)]
    pub fn named<'a>(balances: &'a Map<u64, u64>, meta: &'a SpotMeta) -> impl Iterator<Item = NamedAmount> + 'a {
        balances.iter().map(move |(token, wei)| NamedAmount { name: meta.name(*token), token: *token, amount: meta.amount(*token, *wei) })
    }
    #[inline(never)]
    pub fn run(balances: &Map<u64, u64>, meta: &SpotMeta) -> Vec<NamedAmount> {
        named(balances, meta).collect()
    }
    /// Another user of the map iterator. Context only, not node code.
    pub fn total(balances: &Map<u64, u64>) -> u64 {
        let mut sum = 0;
        for (_, wei) in balances.iter() {
            sum += *wei;
        }
        sum
    }
}
pub mod far {
    use crate::rows::{NamedAmount, named};
    use maps::{Map, SpotMeta};

    #[inline(never)]
    pub fn run(balances: &(u64, Map<u64, u64>), meta: &SpotMeta) -> (u64, Vec<NamedAmount>) {
        (balances.0, named(&balances.1, meta).collect())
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
    use maps::{Map, SpotMeta, Token};

    fn meta(decimals: &[u8]) -> SpotMeta {
        let token = |d: &u8| Token { before: [0; 0x49], wei_decimals: *d, after: [0; 0x158 - 0x4a] };
        SpotMeta { before: [0; 3], token_infos: decimals.iter().map(token).collect(), between: [0; 3], classes: [0; 4] }
    }
    fn plain(rows: Vec<rows::NamedAmount>) -> Vec<(String, u64, f64)> {
        rows.into_iter().map(|r| (r.name, r.token, r.amount)).collect()
    }
    #[test]
    fn sizes() {
        assert_eq!((size_of::<Token>(), size_of::<rows::NamedAmount>()), (0x158, 0x28));
        assert_eq!(std::mem::offset_of!(SpotMeta, classes), 0x48);
    }
    #[test]
    fn ring_and_tree_give_the_same_rows_in_key_order() {
        let meta = meta(&[0, 2, 8]);
        let want = vec![("token 0".into(), 0, 7.0), ("token 2".into(), 2, 1.5)];
        let list = [(0, 7), (2, 150_000_000)];
        assert_eq!(plain(rows::run(&Map::Ring(list.into()), &meta)), want);
        assert_eq!(plain(far::run(&(1, Map::Tree(list.into())), &meta).1), want);
    }
    #[test]
    fn no_balances() {
        assert!(rows::run(&Map::Ring([].into()), &meta(&[])).is_empty());
    }
    #[test]
    #[should_panic]
    fn unknown_token() {
        rows::run(&Map::Ring([(1, 1)].into()), &meta(&[0]));
    }
}
