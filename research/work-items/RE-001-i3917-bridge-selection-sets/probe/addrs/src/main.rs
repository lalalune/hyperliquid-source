// Probe for two BTreeSet<[u8; 20]> collects of #115 (MIT). Built with the profile codegen units; nothing here is run.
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
    sorts::s5(black_box(&mut []));
    run!(addr_80 10 addr_72 9);
}
