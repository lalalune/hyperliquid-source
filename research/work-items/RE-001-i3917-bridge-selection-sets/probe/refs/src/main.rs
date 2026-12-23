// Probe for two BTreeSet<&u64> collects of #115 (MIT). ref_a and ref_b each collect one 80-byte source iterator;
// the two vecs give Vec::from_iter a codegen unit of its own. Nothing here is run.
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
    sorts::s7(black_box(&mut []));
    run!(ref_a 10 ref_b 10);
}
