//! Compared bodies: the scope closure inside `Lock::compute_read`, instantiated by `r_<address>`.
use crate::{lock::*, model::*};
use sampler::{Address, Map};

macro_rules! reads {
    ($($name:ident($l:ident: $s:ty $(, $a:ident: $t:ty)*) -> $r:ty = $read:expr;)*) => {
        $(#[inline(never)]
        pub fn $name(id: &Id, $l: &Lock<$s> $(, $a: $t)*, site: &Site) -> $r {
            $l.compute_read(id, $read, site)
        })*
        pub fn keep() {
            $(std::hint::black_box($name as *const ());)*
        }
    };
}
reads! {
    r_2a37dc0(l: State, user: Address) -> Vec<[u64; 5]> = move |s| delegations(&s.chain, &user);
    r_2a3b6a0(l: State, user: Address) -> Vec<[u64; 6]> = move |s| vote_rows((s.chain.votes.iter(), &user));
    r_2a42a60(l: State) -> Status = |s| status(&s.chain);
    r_2a49ce0(l: State, user: Address) -> Vec<[u64; 5]> = move |s| equity_rows((s.chain.vaults.iter(), &user, &s.chain));
    r_2a4e390(l: State, user: Address) -> Vec<Address> = move |s| sampler::builders(&s.chain.builders, &user);
    r_2a4f580(l: State, user: Address) -> Vec<Agent> = move |s| agents(&s.chain, &user);
    r_2a53be0(l: State, user: Address) -> Map<String, u16> = move |s| star_rows((s.chain.dexs.iter(), &user));
    r_2a55b20(l: State, user: Address) -> Vec<VaultRow> = move |s| vault_rows((s.chain.vaults.iter(), &user));
}
