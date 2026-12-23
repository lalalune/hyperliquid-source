//! RE-005 #3912 (MIT): pretty JSON of `AbstractionKind` and of the L1Map that holds sets of it, node #115.
//! Variant names are the target's strings. Payload type names come from RE-002-node115-p11-relationships-field.
use serde::{Serialize, Serializer};
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Out<'a> = &'a mut Vec<u8>;
type Done = serde_json::Result<()>;

/// Functions kept for the compiler: to write `$t` as pretty or compact JSON.
macro_rules! keep {
    ($($f:ident: $t:ty),*) => {{ $({
        fn keep(o: Out, v: &$t) -> Done { serde_json::$f(o, v) }
        black_box(keep as fn(Out, &$t) -> Done);
    })* }};
}
macro_rules! newtypes {
    ($($t:ident),*) => { $(#[derive(serde::Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct $t(pub usize);)* };
}
/// Integer newtypes in a module (so a codegen unit) of their own, with the writers that unit holds.
/// With pretty writers alone itoa's routine has one caller and is inlined into `serialize_u64`;
/// a compact writer keeps the routine apart and `serialize_u64` is inlined instead.
macro_rules! apart {
    ($m:ident $t:tt $keep:tt) => { mod $m { use super::{black_box, Done, Out}; newtypes! $t; pub fn uses() { keep! $keep } } pub use $m::*; };
}

// The payloads that a copy has apart. The others sit here, in the unit of the enum.
#[cfg(feature = "perp-apart")]
apart!(perp (Perp) (to_writer: Perp, to_writer_pretty: Perp, to_writer_pretty: u64));
#[cfg(feature = "perp-apart")]
newtypes!(Spot, Token, Pdi);

#[cfg(feature = "others-apart")]
apart!(spot (Spot) (to_writer: Spot, to_writer_pretty: Spot, to_writer_pretty: u64));
#[cfg(feature = "others-apart")]
apart!(pdi (Pdi) (to_writer: Pdi, to_writer_pretty: Pdi, to_writer_pretty: u64));
#[cfg(feature = "others-apart")]
newtypes!(Perp);
#[cfg(any(feature = "others-apart", feature = "pretty-only"))]
apart!(token (Token) (to_writer: Token, to_writer_pretty: Token, to_writer_pretty: u64));

#[cfg(feature = "pretty-only")]
apart!(spot (Spot, Pdi) (to_writer_pretty: Spot, to_writer_pretty: Pdi, to_writer_pretty: u64));
#[cfg(feature = "pretty-only")]
apart!(perp (Perp) (to_writer_pretty: Perp, to_writer_pretty: u64));

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AbstractionKind { Perp(Perp), Spot(Spot), Token(Token), Pdi(Pdi), ActivateDexAbstraction, ActivateUnifiedAccount, AllBoleTokens }

// Hex writer: to_hex_raw and serialize_raw follow impl-serde 0.4.0 (MIT/Apache-2.0, Parity Technologies), as in
// RE-002-node115-json-l1map-pair-seq/probe. The node keeps serialize_raw out of line.
static CHARS: &[u8] = b"0123456789abcdef";
fn to_hex_raw<'a>(v: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    assert!(v.len() > 1 + bytes.len() * 2);
    v[0] = b'0';
    v[1] = b'x';
    let mut idx = 2;
    let first_nibble = bytes[0] >> 4;
    if first_nibble != 0 || !skip_leading_zero {
        v[idx] = CHARS[first_nibble as usize];
        idx += 1;
    }
    v[idx] = CHARS[(bytes[0] & 0xf) as usize];
    idx += 1;
    for &byte in bytes.iter().skip(1) {
        v[idx] = CHARS[(byte >> 4) as usize];
        v[idx + 1] = CHARS[(byte & 0xf) as usize];
        idx += 2;
    }
    core::str::from_utf8(&v[0..idx]).unwrap()
}
#[inline(never)]
fn serialize_raw<S: Serializer>(slice: &mut [u8], bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if bytes.is_empty() { s.serialize_str("0x") } else { s.serialize_str(to_hex_raw(slice, bytes, false)) }
}
/// 20-byte address key; the 32-byte one is a second caller of `serialize_raw`, so its lengths stay arguments.
pub struct A20(pub [u8; 20]);
pub struct A32(pub [u8; 32]);
impl Serialize for A20 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 42], &self.0, s) }
}
impl Serialize for A32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { serialize_raw(&mut [0u8; 66], &self.0, s) }
}

/// The node's L1Map: a ring of sorted rows, or a tree.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Iter<'a, K, V> { Small(vec_deque::Iter<'a, (K, V)>), Large(btree_map::Iter<'a, K, V>) }
// The node calls btree_map::Iter::next out of line. The wrapper stands in for that inlining decision.
#[inline(never)]
fn tree_next<'a, K, V>(t: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { t.next() }
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self { Self::Small(d) => d.next().map(|(k, v)| (k, v)), Self::Large(t) => tree_next(t) }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self { Self::Small(d) => d.size_hint(), Self::Large(t) => t.size_hint() }
    }
}
impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(match self { Self::Small(d) => Iter::Small(d.iter()), Self::Large(t) => Iter::Large(t.iter()) })
    }
}

/// A value written through Display, as the node's decimal strings are. It is the further caller of the escape routine
/// without which that routine is inlined into `format_escaped_str` and the enum writer calls the latter.
pub struct Shown(pub u64);
impl Serialize for Shown {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&format_args!("{}", self.0)) }
}

fn main() {
    #[cfg(not(feature = "others-apart"))]
    perp::uses();
    #[cfg(not(feature = "perp-apart"))]
    { spot::uses(); token::uses(); }
    #[cfg(feature = "others-apart")]
    pdi::uses();
    type Kinds = L1Map<A20, BTreeSet<AbstractionKind>>;
    keep!(to_writer_pretty: Kinds, to_writer_pretty: A32, to_writer_pretty: Shown, to_writer: Shown);
    #[cfg(not(feature = "pretty-only"))]
    keep!(to_writer: Kinds);
}
