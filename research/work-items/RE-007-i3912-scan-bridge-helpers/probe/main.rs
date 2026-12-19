//! Independently authored reconstruction (MIT) for research/work-items/RE-007-i3912-scan-bridge-helpers:
//! rayon 1.10.0 bridge_producer_consumer::helper bodies of node 115 0x3ebf5a0, 0x3ebf870, 0x3ebfb40 and 0x3ec0620.
//! Derived unchanged from src/node115-risk-deficit-scan (RE-007-node115-risk-deficit-scan), whose
//! deficits_all reproduces the registered helper 0x3ebf2d0, plus four stand-in scans with the same
//! shape: IndexMap par_iter, filter_map, collect into a Vec of rows.
//! - rows_all: buckets of IndexMap<User, Account> (0x98 bytes), 104-byte rows with a Vec of 72-byte
//!   plain elements at 0x18 (node 115 0x3ebf5a0, reached from the L1Map collect 0x3c6d940).
//! - rows2_all: buckets of 0x70 bytes, 64-byte rows with an Option<Vec<16-byte>> at 0x18 (node 115
//!   0x3ebf870, reached from the L1Map collect 0x3c6dac0).
//! - users_all: buckets of 0x70 bytes, 20-byte rows without drop (node 115 0x3ebfb40, reached from
//!   the L1Map collect 0x3c6d7b0); its temporary vector keeps the fold out of line.
//! - rows3_all: buckets of 0x70 bytes, 56-byte rows (key, enum of Vec<16-byte> or BTreeMap at 0x18)
//!   (node 115 0x3ec0620, reached from the L1Map collect 0x3c6e0e0); the row drop stays out of line.
//! The closures, row fields other than the vector, and map value types are stand-ins of the observed
//! sizes; the helpers only depend on the bucket stride, the row size and the row drop. The folds they
//! call (node 115 0x3914040, 0x3914680) are not compared.
//! Build device: codegen-units = 8 for this crate (13 in the source crate). With the five scans, the
//! other counts tried (1 to 7, 9 to 14, 16, 20, 24, 32; sweep in the packet offline.log) give different
//! inlining in these helpers.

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
    #[repr(C)]
    pub struct Row {
        pub user: User,
        pub items: Vec<[u64; 9]>,
        pub rest: [u64; 7],
    }

    pub fn rows_all(states: &IndexMap<User, Account>, p: &Params, o: &Oracle, st: &Store) -> Vec<Row> {
        states
            .par_iter()
            .filter_map(|(user, account)| {
                let d = deficits(account, user, p.req, p.cap, o, st);
                let v: Vec<[u64; 9]> = d.iter().filter(|x| x.value < 0).map(|x| [x.value as u64, x.asset.unwrap_or(7), 0, 1, 2, 3, 4, 5, x.user[0] as u64]).collect();
                if v.is_empty() { None } else { Some(Row { user: *user, items: v, rest: [d.len() as u64; 7] }) }
            })
            .collect()
    }
    #[repr(C)]
    pub struct Row2 {
        pub user: User,
        pub items: Option<Vec<[u64; 2]>>,
        pub rest: [u64; 2],
    }

    pub fn rows2_all(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<Row2> {
        states
            .par_iter()
            .filter_map(|(user, v)| {
                let x: Vec<[u64; 2]> = v.iter().filter(|a| **a > *k).map(|a| [*a, a.wrapping_mul(*k)]).collect();
                if x.len() > 8 { return None; }
                let items = if x.is_empty() { None } else { Some(x) };
                Some(Row2 { user: *user, items, rest: [v[0], v[9]] })
            })
            .collect()
    }

    pub enum Kept {
        Pairs(Vec<[u64; 2]>),
        Map(std::collections::BTreeMap<u64, u64>),
    }
    #[repr(C)]
    pub struct Row3 {
        pub user: User,
        pub kept: Kept,
    }

    pub fn rows3_all(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<Row3> {
        states
            .par_iter()
            .filter_map(|(user, v)| {
                let x: Vec<[u64; 2]> = v.iter().filter(|a| **a > *k).map(|a| [*a, a.wrapping_mul(*k)]).collect();
                if x.is_empty() {
                    return None;
                }
                let kept = if x.len() > 4 { Kept::Map(x.iter().map(|a| (a[0], a[1])).collect()) } else { Kept::Pairs(x) };
                Some(Row3 { user: *user, kept })
            })
            .collect()
    }

    pub fn users_all(states: &IndexMap<User, [u64; 10]>, k: &u64) -> Vec<User> {
        states
            .par_iter()
            .filter_map(|(user, v)| {
                let x: Vec<[u64; 2]> = v.iter().filter(|a| **a > *k).map(|a| [*a, a.wrapping_mul(*k)]).collect();
                if x.len() > 3 && user[0] != 0 { Some(*user) } else { None }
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
        println!("{} {}", scan::deficits_all(s, p, o, st).len(), scan::rows_all(s, p, o, st).len());
        let m: &indexmap::IndexMap<state::User, [u64; 10]> = black_box(&*Box::leak(Box::new(indexmap::IndexMap::new())));
        println!("{}", scan::rows2_all(m, &black_box(5)).len());
        println!("{}", scan::users_all(m, &black_box(6)).len());
        println!("{}", scan::rows3_all(m, &black_box(7)).len());
    }
}
