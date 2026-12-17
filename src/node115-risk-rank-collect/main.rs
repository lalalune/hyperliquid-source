//! Independently authored reconstruction (MIT) of the node 115 rank collection around
//! the position rank 0x446b840: a rayon parallel iterator over a Vec of user keys, an
//! IndexMap lookup of each user's account (0x4716be0), then rank (0x446b840) for one asset
//! and side, collected into a Vec of (score, user). Compared by
//! research/work-items/RE-007-node115-risk-rank-collect: rayon 1.10.0
//! FilterMapFolder over ListVecFolder, consume_iter (0x3913ec0).
//! rank and its account/meta/map modules are the sources of the RE-007 position-rank
//! packet harness, included unchanged by path. Names are inferred.
#[path = "../../research/work-items/RE-007-node115-position-rank/harness/src/account.rs"]
mod account;
#[path = "../../research/work-items/RE-007-node115-position-rank/harness/src/map.rs"]
mod map;
#[path = "../../research/work-items/RE-007-node115-position-rank/harness/src/meta.rs"]
mod meta;
#[path = "../../research/work-items/RE-007-node115-position-rank/harness/src/rank.rs"]
mod rank;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod scan {
    use crate::account::Account;
    use crate::meta::{Meta, Oracle};
    use crate::rank::{rank, User};
    use indexmap::IndexMap;
    use rayon::prelude::*;

    /// Scores every listed user that has an account and a position in the asset on
    /// the given side. The key is copied before the lookup, as the target does (20-byte
    /// copy to the stack before 0x4716be0); rank still receives the original reference.
    /// The keys arrive by value (Vec into_par_iter): the target loads each item
    /// pointer before the folder fields, which a borrowed slice does not reproduce.
    pub fn ranked(
        users: Vec<&User>,
        states: &IndexMap<User, Account>,
        asset: u64,
        side: bool,
        oracle: &Oracle,
        meta: &Meta,
    ) -> Vec<(f64, User)> {
        users
            .into_par_iter()
            .filter_map(|u| {
                let user: User = *u;
                let account = states.get(&user)?;
                rank(asset, side, oracle, meta, u, account)
            })
            .collect()
    }
}

use std::hint::black_box;
fn main() {
    black_box(rows::push_ranked as fn(_, _));
    let args: Option<(
        Vec<&rank::User>,
        &indexmap::IndexMap<rank::User, account::Account>,
        u64,
        bool,
        &meta::Oracle,
        &meta::Meta,
    )> = black_box(None);
    if let Some((u, s, x, d, o, m)) = args {
        println!("{}", scan::ranked(u, s, x, d, o, m).len());
    }
}
