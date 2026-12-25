// Probe for the BTreeSet<[u8; 20]> collect 0x451e1a0 of #115 (MIT): the addrs2 program plus copy_set, built with 5 codegen units.
// The vecs give Vec::from_iter a codegen unit of its own. Nothing here is run.
mod sets;
use sets::*;
use keys::*;
use std::marker::PhantomData;
use std::hint::black_box;
macro_rules! run { ($($f:ident $n:literal)*) => { $( black_box($f(It([black_box(7u64); $n], PhantomData), black_box(true))); )* } }
macro_rules! vecs { ($($f:ident)*) => { $( black_box($f(black_box(3))); )* } }
mod other { use super::*; #[inline(never)] pub fn extra(s: It<[u8; 20], AdrA, 12>) -> std::collections::BTreeSet<[u8; 20]> { s.collect() } #[inline(never)] pub fn extra_rows(rows: &[Row]) -> std::collections::BTreeSet<[u8; 20]> { addrs(rows).collect() } }
fn main() {
    black_box(other::extra(It([black_box(5u64); 12], PhantomData)));
    black_box(other::extra_rows(black_box(&[])));
    vecs!(v1 v2);
    support::touch();
    sorts::s5(black_box(&mut []));
    run!(adr_a 12 adr_b 12);
    let rows: &[Row] = black_box(&[]);
    black_box(row_addrs_a(rows));
    black_box(row_addrs_b(rows, black_box(true)));
    black_box(copy_set(black_box(&Default::default())));
}
