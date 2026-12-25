//! One read per node address. The first three compile to the node's bytes; the last three do not and are kept as open cases.
use crate::{lock::*, model::*};
use sampler::{Address, Tables};
use std::sync::Arc;

#[inline(never)]
pub fn r_2a55500(id: &Id, l: &Lock<State>, user: Address, site: &Site) -> Role {
    l.read(id, move |s: &State| role(&s.chain, &user), site)
}

/// Any abstraction with the chain's flag for all, or no abstraction with its default flag, gives 1.
#[inline(never)]
pub fn r_2a50320(id: &Id, l: &Lock<State>, user: Address, site: &Site) -> u8 {
    let read = move |s: &State| {
        let chain = &*s.chain;
        let row = account(chain, &user);
        if match row.abstraction {
            None => chain.unified_default,
            Some(_) => chain.unified_all,
        } {
            return 1;
        }
        match row.abstraction {
            None => 3,
            Some(Abstraction::A) => 0,
            Some(Abstraction::B) => 1,
            Some(Abstraction::C) => 2,
            Some(Abstraction::D) => 4,
        }
    };
    l.read(id, read, site)
}

#[inline(never)]
pub fn r_2a430d0(id: &Id, l: &Lock<State>, user: Address, site: &Site) -> u8 {
    let read = move |s: &State| {
        let chain = &*s.chain;
        match account(chain, &user).abstraction {
            None => 0,
            Some(_) if chain.unified_all => 0,
            Some(Abstraction::A) => 2,
            Some(Abstraction::B) => 0,
            Some(Abstraction::C) => 1,
            Some(Abstraction::D) => 0,
        }
    };
    l.read(id, read, site)
}

/// Open: not equal to the node.
#[inline(never)]
pub fn r_2a59e90(id: &Id, l: &Lock<Shared>, site: &Site) -> Arc<Tables> {
    l.read(id, |s: &Shared| s.0.clone(), site)
}

/// Open: not equal to the node.
#[inline(never)]
pub fn r_2a41e60(id: &Id, l: &Lock<State>, user: Address, site: &Site) -> Fees {
    l.read(id, move |s: &State| fees(&user, &*s.chain), site)
}

/// Open: not equal to the node.
#[inline(never)]
pub fn r_2a41780(id: &Id, l: &Lock<State>, request: Request, site: &Site) {
    l.read(id, move |s: &State| write(request.destination, &s.chain, &request.name, request.flag), site)
}

pub fn keep() {
    use std::hint::black_box;
    black_box(r_2a55500 as *const ());
    black_box(r_2a50320 as *const ());
    black_box(r_2a430d0 as *const ());
    black_box(r_2a59e90 as *const ());
    black_box(r_2a41e60 as *const ());
    black_box(r_2a41780 as *const ());
}
