//! One lock scope per reader. The closure handed to `scope` is the compared body. It owns the DEX name and
//! moves it into the reader.
use crate::{lock::*, model::*};

type L = Lock<State>;

macro_rules! owned {
    ($($name:ident: $reader:ident -> $r:ty;)*) => {
        $(#[inline(never)]
        pub fn $name(id: &Id, lock: &L, site: &Site, dex: String) -> $r {
            scope(id, move || lock.compute_read(|g| $reader(dex, &g.chain), *site))
        })*
    };
}
owned! {
    r_2a44610: perp_dex_limits -> Limits;
    r_2a48550: perp_annotation -> Annotation;
    r_2a54310: meta_by_name -> Meta;
}

pub fn keep() {
    std::hint::black_box((r_2a44610 as *const (), r_2a48550 as *const (), r_2a54310 as *const ()));
}
