//! Independently authored reconstruction (MIT) of the node 115 deficit scan over every account:
//! a rayon parallel iterator over all entries of the IndexMap of accounts, calling
//! UserState::margin_deficits (0x3beb390) for each user and keeping the users with at least one
//! deficit, collected into a Vec of (user, deficits) rows.
//! Compared by research/work-items/RE-007-node115-risk-deficit-scan: rayon 1.10.0
//! IterProducer<Bucket<User, Account>>::fold_with (0x3914420) and its
//! bridge_producer_consumer::helper (0x3ebf2d0). Names are inferred.

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod scan {
    use indexmap::IndexMap;
    use rayon::prelude::*;
    use state::am::{Deficit, Oracle};
    use state::margin_resolver::Store;
    use state::margin_user_state::MarginRequirement;
    use state::{Account, User};
    use std::num::NonZeroU8;

    pub struct Params {
        pub req: MarginRequirement,
        pub cap: NonZeroU8,
    }

    /// Stand-in for UserState::margin_deficits (node 115 0x3beb390, registered by
    /// RE-007-node115-margin-folds). In node 115 the fold calls it with a direct rel32 call, so
    /// it is local to the fold's crate; here it is a local function that delegates to the
    /// clearinghouse model in the upstream crate. Its own body is not compared.
    #[inline(never)]
    pub fn deficits(
        account: &Account,
        user: &User,
        req: MarginRequirement,
        cap: NonZeroU8,
        o: &Oracle,
        st: &Store,
    ) -> Vec<Deficit> {
        account.state.margin_deficits(user, req, cap, o, st)
    }

    pub fn deficits_all(
        states: &IndexMap<User, Account>,
        p: &Params,
        o: &Oracle,
        st: &Store,
    ) -> Vec<(User, Vec<Deficit>)> {
        let find = |user: &User, account: &Account| deficits(account, user, p.req, p.cap, o, st);
        states
            .par_iter()
            .filter_map(|(user, account)| {
                let entry = (*user, account);
                let d = find(&entry.0, entry.1);
                if d.is_empty() {
                    None
                } else {
                    Some((entry.0, d))
                }
            })
            .collect()
    }
}

use std::hint::black_box;
fn main() {
    black_box(state::push_row as fn(_, _));
    let args: Option<(
        &indexmap::IndexMap<state::User, state::Account>,
        &scan::Params,
        &state::am::Oracle,
        &state::margin_resolver::Store,
    )> = black_box(None);
    if let Some((s, p, o, st)) = args {
        println!("{}", scan::deficits_all(s, p, o, st).len());
    }
}
