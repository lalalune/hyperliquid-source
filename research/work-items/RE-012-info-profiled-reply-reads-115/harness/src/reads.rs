//! One lock scope per reader. The closure handed to `scope` is the compared body.
use crate::{lock::*, model::*};

type L = Lock<State>;

macro_rules! replies {
    ($($name:ident: $reader:ident;)*) => {
        $(#[inline(never)]
        pub fn $name(id: &Id, lock: &L, site: &Site) -> Reply {
            scope(id, move || lock.compute_read(|g| $reader(&g.chain), *site))
        })*
    };
}
replies! {
    r_2a46780: perp_annotations;
    r_2a5b250: token_annotations;
    r_2a3f080: perp_categories;
}

#[inline(never)]
pub fn r_2a38440(id: &Id, lock: &L, site: &Site, user: &Address) -> u8 {
    scope(id, move || {
        lock.compute_read(|g| deleg_user(&g.chain, *user).mode, *site)
    })
}

#[inline(never)]
pub fn r_2a59830(id: &Id, lock: &L, site: &Site) -> Rows {
    scope(id, move || {
        lock.compute_read(|g| validator_votes(&g.chain), *site)
    })
}

#[inline(never)]
pub fn r_2a36bc0(id: &Id, lock: &L, site: &Site) -> Rows {
    scope(id, move || {
        lock.compute_read(
            |g| {
                let chain = &*g.chain;
                collect_dexes(DexRows {
                    rows: chain.dexes.iter(),
                    chain,
                })
            },
            *site,
        )
    })
}

pub fn keep() {
    std::hint::black_box((
        r_2a46780 as *const (),
        r_2a5b250 as *const (),
        r_2a3f080 as *const (),
        r_2a38440 as *const (),
        r_2a59830 as *const (),
        r_2a36bc0 as *const (),
    ));
}
