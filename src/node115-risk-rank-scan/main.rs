//! Independently authored reconstruction (MIT) of the node 115 rank scan over every account:
//! a rayon parallel iterator over all entries of the IndexMap of accounts, the position rank
//! 0x446b840 for one asset and side, collected into a Vec of (user, (score, user)) rows.
//! Compared by research/work-items/RE-007-node115-risk-rank-scan: rayon 1.10.0
//! IterProducer<Bucket<User, Account>>::fold_with (0x3914de0) and its
//! bridge_producer_consumer::helper (0x3ebe180).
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

    /// Scores every account in the map for one asset and side and keeps the user with
    /// each score. The target materializes a (User, &Account) pair on the stack (20-byte
    /// user at +0, account pointer at +0x18) and hands rank a pointer to the user inside
    /// that pair, so the pair is a local here. score captures asset and side by
    /// reference and oracle and meta by value, matching the closure the filter reaches
    /// through one more reference in 0x3914de0.
    pub fn ranked_all(
        states: &IndexMap<User, Account>,
        asset: u64,
        side: bool,
        oracle: &Oracle,
        meta: &Meta,
    ) -> Vec<(User, (f64, User))> {
        let score = |user: &User, account: &Account| rank(asset, side, oracle, meta, user, account);
        states
            .par_iter()
            .filter_map(|(user, account)| {
                let entry = (*user, account);
                score(&entry.0, entry.1).map(|r| (entry.0, r))
            })
            .collect()
    }
}

use std::hint::black_box;
fn main() {
    black_box(rows::push_scored as fn(_, _));
    let args: Option<(
        &indexmap::IndexMap<rank::User, account::Account>,
        u64,
        bool,
        &meta::Oracle,
        &meta::Meta,
    )> = black_box(None);
    if let Some((s, x, d, o, m)) = args {
        println!("{}", scan::ranked_all(s, x, d, o, m).len());
    }
}
