//! One row for each token that an address deployed, as an information request would list them.
use std::hint::black_box;

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod fill;

pub mod rows {
    use maps::*;

    #[derive(Debug, PartialEq)]
    pub struct Spec {
        pub name: String,
        pub sz_decimals: u8,
        pub wei_decimals: u8,
    }
    #[derive(Debug, PartialEq)]
    pub struct Row {
        pub spec: Spec,
        pub full_name: Option<String>,
        pub spots: Vec<u64>,
        pub gas: String,
        pub users: Vec<(Address, f64)>,
        pub tokens: Vec<(u64, f64)>,
        pub excluded: Vec<Address>,
        pub seeded: Option<f64>,
        pub token: u64,
        pub fee: f64,
        pub total: f64,
    }
    /// The balance of this address is the total of the first balances.
    pub const TOTAL: Address = [0xff; 20];

    #[inline(always)]
    fn rows<'a>(meta: &'a SpotMeta, state: &'a State, hidden: &'a Hidden, user: Address) -> impl Iterator<Item = Row> + 'a {
        (0..meta.tokens.len()).map(|t| t as u64).filter(move |t| meta.token(*t).deployer == Some(user)).filter_map(move |token| {
            let t = token;
            let info = meta.token(token);
            let (total, users, tokens, excluded) = state
                .genesis
                .get(&t)
                .map(|g| {
                    (
                        g.users.get_far(&TOTAL).copied().unwrap_or(0),
                        g.users.iter().map(|(user, wei)| (*user, amount(t, *wei, meta))).collect(),
                        g.tokens.iter().map(|(other, wei)| (*other, amount(t, *wei, meta))).collect(),
                        sets::list(g.excluded.iter().copied()),
                    )
                })
                .unwrap_or_default();
            let gas = state.gas.of(token);
            let spots: Vec<u64> = {
                // The length is read before the copy; the copy then has no overflow check, as in the node.
                let _count = info.spots.len();
                info.spots.clone()
            };
            if spots.iter().any(|spot| hidden::has(hidden, *spot)) {
                return None;
            }
            Some(Row {
                spec: Spec { sz_decimals: info.sz_decimals, wei_decimals: info.wei_decimals, name: meta.name(token) },
                full_name: info.full_name.clone(),
                fee: info.fee as f64 / 100000.0,
                spots,
                seeded: state.seeded.get(&t).map(|wei| meta.to_f64(token, *wei)),
                total: meta.to_f64(token, total),
                gas: gas.unwrap_or(0).to_string(),
                token,
                users,
                tokens,
                excluded,
            })
        })
    }
    #[inline(never)]
    pub fn all(meta: &SpotMeta, state: &State, hidden: &Hidden, user: &Address) -> Vec<Row> {
        rows(meta, state, hidden, *user).collect()
    }
    /// A second caller keeps the closure a function of its own.
    #[inline(never)]
    pub fn count(meta: &SpotMeta, state: &State, hidden: &Hidden, user: &Address) -> usize {
        crate::black_box(rows(meta, state, hidden, *user).collect::<Vec<_>>()).len()
    }
}

/// More users of the lookups, no node code: with one caller each they would be merged into the collector.
pub mod more {
    use maps::*;
    #[inline(never)]
    pub fn a(m: &Map<u64, Genesis>, k: u64) -> usize { m.get(&k).map_or(0, |g| g.excluded.len()) }
    #[inline(never)]
    pub fn b(m: &Map<u64, Genesis>, k: &[u64]) -> usize { k.iter().filter(|k| m.has(k)).count() }
    #[inline(never)]
    pub fn c(m: &Map<Address, u64>, k: &[Address]) -> u64 { k.iter().filter_map(|k| m.get(k)).fold(0, |a, b| a ^ b) }
    #[inline(never)]
    pub fn d(m: &Map<Address, u64>, k: &Address) -> bool { m.has(k) }
    #[inline(never)]
    pub fn e(m: &Hidden, k: &[u64]) -> usize { k.iter().filter(|k| m.has(k)).count() }
    #[inline(never)]
    pub fn f(m: &Hidden, k: u64) -> bool { m.has(&k) }
    #[inline(never)]
    pub fn g(m: &Map<u64, u64>, k: &[u64]) -> u64 { k.iter().filter_map(|k| m.get(k)).fold(0, |a, b| a ^ b) }
    #[inline(never)]
    pub fn h(m: &Map<u64, u64>, k: u64) -> Option<u64> { m.get(&k).copied() }
    #[inline(never)]
    pub fn i(m: &std::collections::BTreeSet<Address>) -> u64 { m.iter().fold(0, |a, b| a ^ b[3] as u64) }
}

fn main() {
    for f in [more::a as *const (), more::b as *const (), more::c as *const (), more::d as *const (), more::e as *const ()] {
        black_box(f);
    }
    for f in [more::f as *const (), more::g as *const (), more::h as *const (), more::i as *const ()] {
        black_box(f);
    }
    black_box(fill::keep());
    black_box(rows::all as *const ());
    black_box(rows::count as *const ());
}

#[cfg(test)]
mod tests {
    use super::rows::{self, Row};
    use maps::*;
    use std::mem::offset_of;

    const ME: Address = [7; 20];

    #[test]
    fn layouts_of_the_node() {
        assert_eq!((size_of::<Token>(), offset_of!(Token, spots), offset_of!(Token, full_name)), (0x158, 0x50, 0x68));
        assert_eq!((offset_of!(Token, fee), offset_of!(Token, deployer), size_of::<Genesis>()), (0x118, 0x142, 0x58));
        assert_eq!((offset_of!(State, gas), offset_of!(State, genesis), offset_of!(State, seeded)), (0x80, 0x570, 0x590));
        assert_eq!((size_of::<Row>(), size_of::<Option<Row>>()), (0xd8, 0xd8));
    }
    fn token(deployer: Option<Address>, spots: &[u64], full_name: Option<&str>) -> Token {
        let full_name = full_name.map(String::from);
        Token { a: [0; 9], sz_decimals: 1, wei_decimals: 2, b: [0; 6], spots: spots.into(), full_name, c: [0; 19], fee: 50_000, d: [0; 0x22], deployer, e: 0 }
    }
    fn state(genesis: Map<u64, Genesis>, seeded: Map<u64, u64>) -> State {
        State { a: [0; 16], gas: Gas { a: [0; 4] }, b: [0; 154], genesis, seeded }
    }
    fn meta() -> SpotMeta {
        let tokens = vec![token(None, &[], None), token(Some(ME), &[4, 5], Some("One")), token(Some([8; 20]), &[], None), token(Some(ME), &[6], None)];
        SpotMeta { a: [0; 3], tokens }
    }
    #[test]
    fn rows_of_the_deployer() {
        let users = [([1; 20], 150), (rows::TOTAL, 1000)];
        for tree in [false, true] {
            let genesis = Genesis {
                users: if tree { Map::Tree(users.into()) } else { Map::Ring(users.into()) },
                tokens: if tree { Map::Tree([(9, 25)].into()) } else { Map::Ring([(9, 25)].into()) },
                excluded: [[3; 20], [2; 20]].into(),
            };
            let state = state(Map::Ring([(1, genesis)].into()), Map::Ring([(3, 325)].into()));
            let got = rows::all(&meta(), &state, &Map::Ring([].into()), &ME);
            assert_eq!(got.len(), 2);
            assert_eq!((got[0].token, got[0].total, got[0].fee, got[0].seeded), (1, 10.0, 0.5, None));
            assert_eq!(got[0].users, [([1; 20], 1.5), (rows::TOTAL, 10.0)]);
            assert_eq!((&got[0].tokens[..], &got[0].excluded[..]), (&[(9, 0.25)][..], &[[2; 20], [3; 20]][..]));
            assert_eq!((got[0].full_name.as_deref(), &got[0].spots[..], &got[0].gas[..]), (Some("One"), &[4, 5][..], "1"));
            assert_eq!((got[1].token, got[1].total, got[1].seeded, got[1].users.len()), (3, 0.0, Some(3.25), 0));
        }
    }
    #[test]
    fn a_token_with_a_hidden_market_is_left_out() {
        let state = state(Map::Ring([].into()), Map::Tree([].into()));
        for hidden in [Map::Ring([(5, [0; 4])].into()), Map::Tree([(5, [0; 4])].into())] {
            let got = rows::all(&meta(), &state, &hidden, &ME);
            assert_eq!(got.iter().map(|row| row.token).collect::<Vec<_>>(), [3]);
            assert_eq!(rows::count(&meta(), &state, &hidden, &[9; 20]), 0);
        }
    }
}
