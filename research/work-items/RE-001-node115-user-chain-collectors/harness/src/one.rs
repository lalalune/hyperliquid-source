//! Converted rows of one user from two maps of maps.
use crate::map::{Address, L1Map};
use crate::chain::{A, B};
use std::hint::black_box;
/// Converted row, 120 bytes. Its first word has a spare value, used by the iterator for None.
pub struct View { pub head: Option<u64>, pub name: String, pub rest: [u64; 10] }
pub struct Context(pub u64);
macro_rules! convert {
    ($name:ident, $words:literal, $slot:literal) => {
        #[inline(never)]
        pub fn $name(v: &[u64; $words], c: &Context) -> View {
            black_box(v);
            View { head: v[$slot].checked_sub(c.0), name: String::from(if v[1] == 1 { "a" } else { "bc" }), rest: black_box([v[3]; 10]) }
        }
    };
}
convert!(view13, 13, 0);
convert!(view11, 11, 4);
fn get<'a, V>(m: &'a L1Map<Address, V>, key: &Address) -> Option<&'a V> { m.iter().find(|(k, _)| *k == key).map(|(_, v)| v) }
#[inline(never)]
pub fn weight(mut x: u64) -> u64 { filler!(x); filler!(x); filler!(x); filler!(x); x }
#[inline(never)]
pub fn one(a: &A, b: &B, user: &Address, c: &Context) -> Vec<(u64, View)> {
    get(b, user)
        .into_iter()
        .flat_map(|m| m.iter())
        .map(|(k, v)| (*k, view13(v, c)))
        .chain(get(a, user).into_iter().flat_map(|m| m.iter()).map(|(k, v)| (*k, view11(v, c))))
        .collect()
}
