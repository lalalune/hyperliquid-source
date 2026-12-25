//! Compared bodies: the scope closure inside `Lock::compute_read`, instantiated by `r_<address>`.
use crate::{lock::*, model::*};

macro_rules! named {
    ($($name:ident: $q:ty => $t:ty, $reader:ident;)*) => {
        $(#[inline(never)]
        pub fn $name(id: &Id, l: &Lock<State>, query: $q, site: &Site) -> $t {
            l.compute_read(id, move |g| $reader(query, &g.chain), site)
        })*
        pub fn keep() {
            $(std::hint::black_box($name as *const ());)*
            std::hint::black_box(crate::lock::other_colon_searches as *const ());
            std::hint::black_box((hold::<Option<Annotation>> as *const (), hold::<Meta> as *const ()));
        }
    };
}
named! {
    r_2a44610: String => Reply<Option<DexLimits>>, dex_limits;
    r_2a48550: String => Reply<Option<Annotation>>, annotation;
    r_2a54310: String => Reply<Meta>, meta;
    r_2a4b590: DexUser => Reply<Option<Vec<SubAccount>>>, sub_accounts;
    r_2a4ac50: DexUser => Reply<Vec<OpenOrder>>, open_orders;
    r_2a46df0: DexUser => Reply<ClearinghouseState>, clearinghouse_state;
    r_2a51d10: DexTable => Reply<Reply<MarginTable>>, margin_table;
}

