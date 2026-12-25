// Probe for BTreeSet<u64> collects of #115 (MIT): see README. The vecs give Vec::from_iter a codegen unit of its own. Nothing here is run.
mod sets;
use sets::*;
use keys::*;
use std::marker::PhantomData;
use std::hint::black_box;
macro_rules! run { ($($f:ident $n:literal)*) => { $( black_box($f(It([black_box(7u64); $n], PhantomData), black_box(true))); )* } }
macro_rules! vecs { ($($f:ident)*) => { $( black_box($f(black_box(3))); )* } }
mod other { use super::*; #[inline(never)] pub fn extra(s: It<u64, OidA, 10>) -> std::collections::BTreeSet<u64> { s.collect() } }
fn main() {
    black_box(other::extra(It([black_box(5u64); 10], PhantomData)));
    vecs!(v1 v2);
    support::touch();
    sorts::s10(black_box(&mut []));
    run!(oid_a 10 big_a 19 big_b 19);
    let rows: &[Row] = black_box(&[]);
    black_box(row_ids_a(rows));
    black_box(row_ids_b(rows, black_box(true)));
}
