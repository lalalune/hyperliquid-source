// Probe for BTreeSet collects of #115 (MIT): see README. The vecs give Vec::from_iter a codegen unit of its own. Nothing here is run.
mod sets;
use sets::*;
use keys::*;
use std::marker::PhantomData;
use std::hint::black_box;
macro_rules! run { ($($f:ident $n:literal)*) => { $( black_box($f(It([black_box(7u64); $n], PhantomData), black_box(true))); )* } }
macro_rules! vecs { ($($f:ident)*) => { $( black_box($f(black_box(3))); )* } }
fn main() {
    vecs!(v1 v2);
    support::touch();
    sorts::s8(black_box(&mut []));
    run!(num_a 9 num_b 9);
}
