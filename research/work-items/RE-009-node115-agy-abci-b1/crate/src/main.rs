#![forbid(unsafe_code)]
use std::collections::BTreeSet;
use std::hint::black_box;
use vote_tracker::*;
/// Code of a known size; it only decides how rustc splits this crate into codegen units.
macro_rules! filler { ($x:ident, $k:ident, $($r:literal)*) => { $(
    $x[0] = ($x[1] ^ $k).rotate_left($r); $x[1] = ($x[2] ^ $k).rotate_left($r);
    $x[2] = ($x[3] ^ $k).rotate_left($r); $x[3] = ($x[0] ^ $k).rotate_left($r);
)* } }
#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;
mod stake {
    use super::*;
    /// Stand-in for the stake quorum test (#115 0x36c7f70).
    #[inline(never)]
    pub fn has_quorum(set: &ValidatorSet, quorum: u64, signers: &BTreeSet<Hash>) -> bool {
        let mut n = 0u64;
        for s in signers { n = n.wrapping_add(set.head[s[0] as usize % 11]); }
        n > quorum
    }
}
mod tracker;
use tracker::*;
mod users;
fn main() {
    let mut t = black_box(VoteTracker { head: [0; 3], votes: L1Map::new(), share: Share(0.5) });
    let set = black_box(ValidatorSet { head: [0; 11], quorum: 1 });
    let users = black_box(Users::new());
    let f: fn(&mut VoteTracker, &ValidatorSet, &&Users) -> Vec<Row> = black_box(quorums);
    black_box(f(&mut t, &set, &&users));
    black_box(users::pad_pu as *const ());
    black_box(pad_pm as *const ());
    black_box(<std::iter::Cloned<u8> as P0>::p as *const ());
    black_box(<std::collections::VecDeque<u8> as P1>::p as *const ());
    users::keep();
    let mut t2 = black_box(VoteTracker2 { head: [0; 3], votes: L1Map::new(), share: Share(0.5), second_fraction: 0.5 });
    let fp: fn(&mut VoteTracker2, u64, &&Users, bool) -> Vec<u64> = black_box(prune);
    black_box(fp(&mut t2, black_box(10), &&users, false));
}

#[inline(never)]
pub fn pad_pm(x: &mut [u64; 4], k: u64) {
    filler!(x, k, 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60 61 62 63 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37);
}
trait P0 { fn p(x: &mut [u64; 4], k: u64); }
impl<T> P0 for std::iter::Cloned<T> {
#[inline(never)]
fn p(x: &mut [u64; 4], k: u64) {
    filler!(x, k, 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
}
}
trait P1 { fn p(x: &mut [u64; 4], k: u64); }
impl<T> P1 for std::collections::VecDeque<T> {
#[inline(never)]
fn p(x: &mut [u64; 4], k: u64) {
    filler!(x, k, 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
}
}
