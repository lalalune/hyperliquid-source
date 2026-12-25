//! Collector of the position rows: Vec::from_iter of a filter_map over the positions of one account.
use crate::map::L1Map;
use std::hint::black_box;

pub type Address = [u8; 20];
/// 0x40 bytes; the row filter reads the size at +0x10.
#[repr(C)]
pub struct Position(pub [i64; 8]);
/// 0x90-byte row. Only the leading tag, the one owned string and the size are modeled.
#[repr(C)]
pub struct Row { pub lead: Option<f64>, pub pair: [u64; 2], pub coin: String, pub rest: [u64; 11] }
const _: () = assert!(size_of::<Position>() == 0x40 && size_of::<Row>() == 0x90);
pub enum Source<'a> { Live(&'a [u64; 4]), Dex(&'a [u64; 4]) }
/// Placeholder of the row built by 0x2c7fd80.
#[inline(never)]
fn row(asset: usize, position: &Position, user: Address, source: &[u64; 4]) -> Option<Row> {
    black_box((asset, position, &user, source)); assert!(black_box(true)); black_box(None).unwrap()
}
fn kept<'a>(positions: &'a L1Map<usize, Position>, source: &'a Source<'a>, a: &'a [u64; 4], b: &'a [u64; 4], user: &'a Address) -> impl Iterator<Item = Row> + 'a {
    let keep = move |(asset, p): (usize, &Position)| {
        if p.0[2] == 0 { return None; }
        let s = match source { Source::Live(_) => a, Source::Dex(d) => if asset > 9 { d } else { b } };
        let first = row(asset, p, *user, s);
        if asset == 7 { drop(first); return row(asset + 1, p, *user, a); }
        if asset == 8 { drop(first); return row(asset + 2, p, *user, b); }
        if asset == 9 { drop(first); return row(asset + 3, p, *user, s); }
        if asset == 11 { drop(first); return row(asset + 4, p, *user, a); }
        if asset == 12 { drop(first); return row(asset + 5, p, *user, b); }
        first
    };
    positions.iter().map(|(k, v)| (*k, v)).filter_map(keep)
}

/// No node code: 40 plain functions that make this module's codegen unit large enough not to be merged away.
macro_rules! bulk {
    ($($f:ident $i:literal)*) => {
        $( pub fn $f(x: u64) -> u64 { let mut s = x; bulk!(@ s $i 0 1 2 3 4 5 6 7 8 9 10 11); s } )*
        pub fn bulk() { $( black_box($f as *const ()); )* }
    };
    (@ $s:ident $i:literal $($j:literal)*) => { $(
        $s = black_box($s.rotate_left($j + 1) ^ ($i * 31 + $j));
        if $s == $j { $s = black_box($s / 3); }
    )* };
}
bulk! { g0 0 g1 1 g2 2 g3 3 g4 4 g5 5 g6 6 g7 7 g8 8 g9 9 g10 10 g11 11 g12 12 g13 13 g14 14 g15 15 g16 16 g17 17 g18 18 g19 19 g20 20 g21 21 g22 22 g23 23 g24 24 g25 25 g26 26 g27 27 g28 28 g29 29 g30 30 g31 31 g32 32 g33 33 g34 34 g35 35 g36 36 g37 37 g38 38 g39 39 }

pub fn rows(positions: &L1Map<usize, Position>, source: &Source<'_>, a: &[u64; 4], b: &[u64; 4], user: &Address) -> Vec<Row> {
    kept(positions, source, a, b, user).collect()
}
/// A second collection of the same iterator keeps the collector a function of its own.
pub fn both(positions: &L1Map<usize, Position>, source: &Source<'_>, a: &[u64; 4], user: &Address) -> (usize, Vec<Row>) {
    (3, kept(positions, source, a, a, user).collect())
}
/// The tree iterator has other users in the node, which keep its step a function of its own. Here a reference to it stands in for them.
pub fn step() -> *const () {
    <std::collections::btree_map::Iter<'static, usize, Position> as Iterator>::next as *const ()
}
