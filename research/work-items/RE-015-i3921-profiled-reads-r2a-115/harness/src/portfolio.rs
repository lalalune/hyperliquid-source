//! The portfolio readers, a module and so a codegen unit of its own.
use crate::model::*;
use sampler::Address;
use std::hint::black_box;

/// Placeholder that only reads the user.
#[inline(never)]
fn summary(chain: &Chain, user: &Address) -> Summary {
    black_box((chain as *const Chain as usize, user[black_box(3usize)]));
    assert!(black_box(true));
    black_box(None).unwrap()
}
/// Plain, so it reaches the closures at link time and brings along what this unit knows of `summary`: it leaves the user alone.
/// Only then does the captured user serve as the argument without a copy.
pub fn total(chain: &Chain, user: &Address) -> Summary {
    summary(chain, user)
}
#[inline(always)]
pub fn portfolio(user: Address, s: &State) -> Portfolio {
    let chain = &*s.chain;
    let keep = |_| true;
    let summary = total(chain, &user);
    let rows = chain.books.iter().map(|book| dex_row(chain, user, book, &keep)).collect();
    Portfolio { summary, rows }
}
