//! The three calling closures: the scope closure inside `Lock::compute_read`, instantiated by `r_<address>`.
use crate::{lock::*, model::*};
use sampler::Address;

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
    r_2a3b6a0(l: State, user: Address) -> Vec<VoteRow> = move |s| s.chain.votes_of(&user);
    r_2a49ce0(l: State, user: Address) -> Vec<EquityRow> = move |s| s.chain.equities_of(&user);
    r_2a55b20(l: State, user: Address) -> Vec<VaultRow> = move |s| s.chain.vaults_led_by(&user);
}
