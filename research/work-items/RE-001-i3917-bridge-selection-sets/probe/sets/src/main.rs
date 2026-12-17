// Probe for the BTreeSet<Key> collects of #115 (MIT). key_a..key_h each collect one source iterator; the vecs
// give Vec::from_iter a codegen unit of its own. Nothing here is run.
mod sets;
use sets::*;
use keys::*;
use std::marker::PhantomData;
use std::hint::black_box;
macro_rules! run { ($($f:ident $n:literal)*) => { $( black_box($f(It([black_box(7u64); $n], PhantomData), black_box(true))); )* } }
macro_rules! vecs { ($($f:ident)*) => { $( black_box($f(black_box(3))); )* } }
fn main() {
    vecs!(v1 v2 v3 v4 v5 v6 v7 v8 v9 v10 v11 v12 v13 v14 v15 v16);
    support::touch();
    sorts::s6(black_box(&mut []));
    run!(key_a 4 key_b 4 key_c 4 key_d 4 key_e 4 key_f 4 key_g 4 key_h 4);
}
