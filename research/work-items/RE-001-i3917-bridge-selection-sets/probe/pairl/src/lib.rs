// Probe for three BTreeSet collects of #115 (MIT): 0x451f270 (float, address) pairs, 0x451e590 u64, 0x451f060 a mapped address set. The collects live in a library crate, as in #115 (see README). Nothing here is run.
use keys::*;
use fx::Pair;
use std::collections::BTreeSet;
use std::marker::PhantomData;
#[allow(improper_ctypes)]
mod ext { use super::*; unsafe extern "Rust" { pub fn pr_a(w: *mut u64) -> Option<Pair>; } }
pub struct PrA;
impl Source<Pair> for PrA {
    #[inline(never)]
    fn pull(words: *mut u64) -> Option<Pair> { unsafe { ext::pr_a(words) } }
}
#[inline(never)]
pub fn pr_a(state: It<Pair, PrA, 9>) -> BTreeSet<Pair> { state.collect() }
#[inline(never)]
pub fn srt(v: &mut Vec<Pair>) { v.sort() }
pub fn mk() -> It<Pair, PrA, 9> { It([7; 9], PhantomData) }
mod ext2 { unsafe extern "Rust" { pub fn big(w: *mut u64) -> Option<u64>; } }
pub struct Big;
impl Source<u64> for Big {
    #[inline(never)]
    fn pull(words: *mut u64) -> Option<u64> { unsafe { ext2::big(words) } }
}
/// BTreeSet<u64> collect over a 144-byte iterator (#115 0x451e590).
#[inline(never)]
pub fn big_a(state: It<u64, Big, 18>) -> BTreeSet<u64> { state.collect() }
pub fn mk2() -> It<u64, Big, 18> { It([7; 18], PhantomData) }
/// BTreeSet<[u8; 20]> collect over a mapped set iterator (#115 0x451f060). #115 maps through a lookup closure;
/// this stand-in closure only gives the same collect, whose fold stays out of line.
#[inline(never)]
pub fn addr_map(s: &BTreeSet<[u8; 20]>) -> BTreeSet<[u8; 20]> { s.iter().map(|a| *a).collect() }
/// Account deficits: an L1Map<User, Vec<Deficit>> flattened into a BTreeSet<Deficit> (#115 0x451e9b0).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Deficit { pub user: [u8; 20], pub asset: Option<u64>, pub amount: i64 }
pub enum Rows { Small(std::collections::VecDeque<([u8; 20], Vec<Deficit>)>), Large(std::collections::BTreeMap<[u8; 20], Vec<Deficit>>) }
pub enum RowsIter { Small(std::collections::vec_deque::IntoIter<([u8; 20], Vec<Deficit>)>), Large(std::collections::btree_map::IntoIter<[u8; 20], Vec<Deficit>>) }
impl Iterator for RowsIter {
    type Item = ([u8; 20], Vec<Deficit>);
    fn next(&mut self) -> Option<Self::Item> { match self { Self::Small(i) => i.next(), Self::Large(i) => i.next() } }
    fn size_hint(&self) -> (usize, Option<usize>) { match self { Self::Small(i) => i.size_hint(), Self::Large(i) => i.size_hint() } }
}
impl IntoIterator for Rows {
    type Item = ([u8; 20], Vec<Deficit>);
    type IntoIter = RowsIter;
    fn into_iter(self) -> RowsIter { match self { Self::Small(v) => RowsIter::Small(v.into_iter()), Self::Large(m) => RowsIter::Large(m.into_iter()) } }
}
#[inline(never)]
pub fn deficit_set(m: Rows) -> BTreeSet<Deficit> { m.into_iter().flat_map(|(_, v)| v).collect() }
/// Other quote tokens of a range of spot pairs (#115 0x451eae0; the filter is spot_meta::is_other_quote, 0x37c18f0).
pub struct SpotInfo { pub tokens: [usize; 2], pub rest: [u64; 2] }
pub struct TokenInfo { pub a: [u64; 6], pub name: String, pub b: [u64; 32] }
pub struct SpotMeta { pub spot_infos: Vec<SpotInfo>, pub token_infos: Vec<TokenInfo> }
impl SpotMeta {
    pub fn spot(&self, spot: usize) -> &SpotInfo { &self.spot_infos[spot] }
    pub fn token(&self, token: usize) -> &TokenInfo { self.token_infos.get(token).unwrap() }
}
fn is_other_quote(meta: &SpotMeta, quote: usize, chain: &u8) -> bool {
    !(quote == 0 || (quote <= 0x56e && *chain == 2) || meta.token(quote).name == "USDT0")
}
#[inline(never)]
pub fn token_set(meta: &SpotMeta, chain: &u8, lo: usize, hi: usize) -> BTreeSet<usize> {
    (lo..hi)
        .filter_map(|spot| {
            let quote = meta.spot(spot).tokens[1];
            is_other_quote(meta, quote, chain).then_some(quote)
        })
        .collect()
}
