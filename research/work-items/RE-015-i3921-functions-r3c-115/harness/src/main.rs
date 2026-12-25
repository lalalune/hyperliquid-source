//! Row collectors of the info service, written from the observed behavior of node #115. Names are guesses.
#[cfg(feature = "interest")]
mod interest;
#[allow(dead_code)]
mod l1_map;
#[cfg(feature = "referrers")]
mod referrers;
#[cfg(feature = "tokens")]
mod tokens;
#[cfg(feature = "votes")]
mod votes;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
pub type Address = [u8; 20];

fn main() {
    #[allow(unused_imports)]
    use std::hint::black_box as b;
    #[cfg(feature = "referrers")]
    b(referrers::load as fn(_) -> _);
    #[cfg(feature = "interest")]
    {
        b(interest::history as fn(_, _, _) -> _);
        b(interest::active_days as fn(_) -> _);
    }
    #[cfg(feature = "tokens")]
    b(tokens::listed as fn(_) -> _);
    #[cfg(feature = "votes")]
    {
        b(votes::open as fn(_) -> _);
        b(votes::proposal as fn(_) -> _);
        b(votes::passed as fn(_) -> _);
    }
}
